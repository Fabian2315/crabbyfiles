//! Tracked changes + redline (Leap-35): the shared model
//! behind the Writer Review tracked-changes panel, the
//! `--tracked-changes` CLI and the
//! `writer_tracked_changes_preview` /
//! `writer_tracked_changes_apply` agent verbs.
//!
//! [`crate::compare`] answers "what changed between these
//! drafts?"; this module turns that answer into a reviewable
//! redline: pending insert / delete / replace / format
//! changes with authors, accepted or rejected one by one,
//! all at once, or by author. Resolving a change twice, an
//! unknown id, or an author with nothing pending refuses —
//! never a silent no-op presented as done. The final block
//! list is derived from the stored base blocks plus the
//! accepted set, so rejecting everything reproduces the
//! original exactly. Persistence is a strict atomic
//! owner-only (0600) sidecar; symlink / corrupt / oversized
//! files are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const TRACKED_FILE: &str = "tracked-changes.txt";
pub const MAX_TRACKED_BYTES: usize = 512 * 1024;
pub const MAX_CHANGES: usize = 500;
pub const MAX_BLOCKS: usize = 500;
pub const MAX_TEXT_CHARS: usize = 2_000;
pub const MAX_AUTHOR_CHARS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackedKind {
    Insert,
    Delete,
    Replace,
    Format,
}

impl TrackedKind {
    pub fn token(&self) -> &'static str {
        match self {
            TrackedKind::Insert => "insert",
            TrackedKind::Delete => "delete",
            TrackedKind::Replace => "replace",
            TrackedKind::Format => "format",
        }
    }
    pub fn parse(text: &str) -> Result<TrackedKind, String> {
        match text {
            "insert" => Ok(TrackedKind::Insert),
            "delete" => Ok(TrackedKind::Delete),
            "replace" => Ok(TrackedKind::Replace),
            "format" => Ok(TrackedKind::Format),
            other => Err(format!(
                "unknown tracked-change kind {other:?} (insert|delete|replace|format)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeState {
    Pending,
    Accepted,
    Rejected,
}

impl ChangeState {
    pub fn token(&self) -> &'static str {
        match self {
            ChangeState::Pending => "pending",
            ChangeState::Accepted => "accepted",
            ChangeState::Rejected => "rejected",
        }
    }
    pub fn parse(text: &str) -> Result<ChangeState, String> {
        match text {
            "pending" => Ok(ChangeState::Pending),
            "accepted" => Ok(ChangeState::Accepted),
            "rejected" => Ok(ChangeState::Rejected),
            other => Err(format!("unknown change state {other:?}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedChange {
    pub id: String,
    pub author: String,
    pub kind: TrackedKind,
    /// Base-block index the change anchors to. Inserts go
    /// before this block (`base.len()` appends at the end).
    pub block: usize,
    pub before: String,
    pub after: String,
    pub note: String,
    pub state: ChangeState,
    pub created_unix: u64,
}

fn valid_text(text: &str, what: &str, allow_empty: bool) -> Result<(), String> {
    if !allow_empty && text.trim().is_empty() {
        return Err(format!("tracked change {what} is empty"));
    }
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err(format!(
            "tracked change {what} over {MAX_TEXT_CHARS} chars; refusing"
        ));
    }
    if text.chars().any(|c| c.is_control() && c != '\n') {
        return Err(format!("tracked change {what} holds control characters"));
    }
    Ok(())
}

fn valid_author(author: &str) -> Result<(), String> {
    if author.trim().is_empty() || author.trim() != author {
        return Err("tracked change author is empty or padded".into());
    }
    if author.chars().count() > MAX_AUTHOR_CHARS {
        return Err(format!(
            "tracked change author over {MAX_AUTHOR_CHARS} chars; refusing"
        ));
    }
    if author.chars().any(|c| c.is_control()) {
        return Err("tracked change author holds control characters".into());
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackedChanges {
    pub title: String,
    /// Original blocks the changes anchor to.
    pub base: Vec<String>,
    pub changes: Vec<TrackedChange>,
}

impl TrackedChanges {
    pub fn new(title: &str, base: Vec<String>) -> Result<TrackedChanges, String> {
        valid_text(title, "title", false)?;
        if base.len() > MAX_BLOCKS {
            return Err(format!(
                "tracked changes base has {} blocks; {MAX_BLOCKS} max, refusing",
                base.len()
            ));
        }
        for block in &base {
            valid_text(block, "base block", true)?;
        }
        Ok(TrackedChanges {
            title: title.to_string(),
            base,
            changes: Vec::new(),
        })
    }

    /// Redline two drafts: LCS-align base vs revised blocks;
    /// removed+added neighbours pair as one replace, the
    /// rest become deletes / inserts by `author`, all
    /// pending. Identical drafts yield zero changes.
    pub fn redline(
        title: &str,
        author: &str,
        base: Vec<String>,
        revised: &[String],
        now: u64,
    ) -> Result<TrackedChanges, String> {
        valid_author(author)?;
        if revised.len() > MAX_BLOCKS {
            return Err(format!(
                "revised draft has {} blocks; {MAX_BLOCKS} max, refusing",
                revised.len()
            ));
        }
        for block in revised {
            valid_text(block, "revised block", true)?;
        }
        let mut doc = TrackedChanges::new(title, base)?;
        // LCS lengths (bounded: 500x500).
        let (n, m) = (doc.base.len(), revised.len());
        let mut lcs = vec![vec![0usize; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                lcs[i][j] = if doc.base[i] == revised[j] {
                    lcs[i + 1][j + 1] + 1
                } else {
                    lcs[i + 1][j].max(lcs[i][j + 1])
                };
            }
        }
        // Walk: collect (delete, insert) runs between matches.
        let (mut i, mut j) = (0usize, 0usize);
        while i < n || j < m {
            if i < n && j < m && doc.base[i] == revised[j] {
                i += 1;
                j += 1;
                continue;
            }
            let anchor = i;
            let mut removed: Vec<usize> = Vec::new();
            let mut added: Vec<String> = Vec::new();
            while i < n || j < m {
                if i < n && j < m && doc.base[i] == revised[j] {
                    break;
                }
                if j < m && (i == n || lcs[i][j + 1] >= lcs[i + 1][j]) {
                    added.push(revised[j].clone());
                    j += 1;
                } else if i < n {
                    removed.push(i);
                    i += 1;
                } else {
                    break;
                }
            }
            let pairs = removed.len().min(added.len());
            for k in 0..pairs {
                let at = removed[k];
                doc.push_change(
                    author,
                    TrackedKind::Replace,
                    at,
                    doc.base[at].clone(),
                    added[k].clone(),
                    "",
                    now,
                )?;
            }
            for &at in &removed[pairs..] {
                doc.push_change(
                    author,
                    TrackedKind::Delete,
                    at,
                    doc.base[at].clone(),
                    String::new(),
                    "",
                    now,
                )?;
            }
            for text in &added[pairs..] {
                doc.push_change(
                    author,
                    TrackedKind::Insert,
                    anchor + pairs,
                    String::new(),
                    text.clone(),
                    "",
                    now,
                )?;
            }
        }
        Ok(doc)
    }

    pub fn push_change(
        &mut self,
        author: &str,
        kind: TrackedKind,
        block: usize,
        before: String,
        after: String,
        note: &str,
        now: u64,
    ) -> Result<String, String> {
        valid_author(author)?;
        valid_text(&before, "before text", true)?;
        valid_text(&after, "after text", true)?;
        valid_text(note, "note", true)?;
        if self.changes.len() >= MAX_CHANGES {
            return Err(format!(
                "tracked changes already hold {MAX_CHANGES} changes; refusing"
            ));
        }
        match kind {
            TrackedKind::Insert => {
                if !before.is_empty() || after.trim().is_empty() {
                    return Err("insert change needs empty before and non-empty after".into());
                }
                if block > self.base.len() {
                    return Err(format!(
                        "insert anchor block {block} past base end {}; refusing",
                        self.base.len()
                    ));
                }
            }
            TrackedKind::Delete | TrackedKind::Replace | TrackedKind::Format => {
                if block >= self.base.len() {
                    return Err(format!(
                        "{} anchor block {block} outside base of {}; refusing",
                        kind.token(),
                        self.base.len()
                    ));
                }
                if before != self.base[block] {
                    return Err(format!(
                        "{} before text does not match base block {block}; refusing",
                        kind.token()
                    ));
                }
                match kind {
                    TrackedKind::Delete if !after.is_empty() => {
                        return Err("delete change needs empty after text".into());
                    }
                    TrackedKind::Replace if after.trim().is_empty() || after == before => {
                        return Err("replace change needs different non-empty after text".into());
                    }
                    TrackedKind::Format if after != before || note.trim().is_empty() => {
                        return Err(
                            "format change keeps the text and needs a note naming the formatting"
                                .into(),
                        );
                    }
                    _ => {}
                }
            }
        }
        // One pending structural change per base block, so
        // the final text is never ambiguous.
        if kind != TrackedKind::Insert
            && self.changes.iter().any(|c| {
                c.state == ChangeState::Pending && c.kind != TrackedKind::Insert && c.block == block
            })
        {
            return Err(format!(
                "base block {block} already has a pending structural change; refusing"
            ));
        }
        let id = format!("chg-{}", self.changes.len() + 1);
        self.changes.push(TrackedChange {
            id: id.clone(),
            author: author.to_string(),
            kind,
            block,
            before,
            after,
            note: note.to_string(),
            state: ChangeState::Pending,
            created_unix: now,
        });
        Ok(id)
    }

    pub fn pending_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.state == ChangeState::Pending)
            .count()
    }

    pub fn authors(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for change in &self.changes {
            if !out.contains(&change.author) {
                out.push(change.author.clone());
            }
        }
        out
    }

    /// Accept/reject one change. Already-resolved or unknown
    /// ids refuse; the state is never silently re-decided.
    pub fn resolve(&mut self, id: &str, accept: bool) -> Result<String, String> {
        let change = self
            .changes
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| format!("no tracked change {id:?}"))?;
        if change.state != ChangeState::Pending {
            return Err(format!(
                "tracked change {id} is already {}; refusing to re-decide",
                change.state.token()
            ));
        }
        change.state = if accept {
            ChangeState::Accepted
        } else {
            ChangeState::Rejected
        };
        Ok(format!(
            "{} {} by {} {}",
            change.id,
            change.kind.token(),
            change.author,
            change.state.token()
        ))
    }

    /// Accept/reject every pending change (optionally only
    /// one author's). Nothing pending in scope refuses.
    pub fn resolve_scope(&mut self, author: Option<&str>, accept: bool) -> Result<usize, String> {
        if let Some(author) = author {
            valid_author(author)?;
        }
        let mut count = 0usize;
        for change in &mut self.changes {
            if change.state == ChangeState::Pending
                && author.map(|a| a == change.author).unwrap_or(true)
            {
                change.state = if accept {
                    ChangeState::Accepted
                } else {
                    ChangeState::Rejected
                };
                count += 1;
            }
        }
        if count == 0 {
            return Err(match author {
                Some(author) => format!("no pending tracked changes by {author:?}; refusing"),
                None => "no pending tracked changes; refusing".into(),
            });
        }
        Ok(count)
    }

    /// Final blocks: base with accepted changes applied;
    /// pending and rejected changes keep the original text.
    pub fn final_blocks(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (index, block) in self.base.iter().enumerate() {
            for change in &self.changes {
                if change.kind == TrackedKind::Insert
                    && change.block == index
                    && change.state == ChangeState::Accepted
                {
                    out.push(change.after.clone());
                }
            }
            let structural = self.changes.iter().find(|c| {
                c.kind != TrackedKind::Insert
                    && c.block == index
                    && c.state == ChangeState::Accepted
            });
            match structural {
                Some(change) if change.kind == TrackedKind::Delete => {}
                Some(change) => out.push(change.after.clone()),
                None => out.push(block.clone()),
            }
        }
        for change in &self.changes {
            if change.kind == TrackedKind::Insert
                && change.block == self.base.len()
                && change.state == ChangeState::Accepted
            {
                out.push(change.after.clone());
            }
        }
        out
    }

    pub fn summary(&self) -> String {
        let accepted = self
            .changes
            .iter()
            .filter(|c| c.state == ChangeState::Accepted)
            .count();
        let rejected = self
            .changes
            .iter()
            .filter(|c| c.state == ChangeState::Rejected)
            .count();
        format!(
            "tracked changes for {:?}: {} pending, {} accepted, {} rejected, authors {}",
            self.title,
            self.pending_count(),
            accepted,
            rejected,
            self.authors().join(", ")
        )
    }

    /// Lines shared by GUI / CLI / agent.
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for change in self.changes.iter().take(max) {
            let detail = match change.kind {
                TrackedKind::Insert => format!("insert {:?}", change.after),
                TrackedKind::Delete => format!("delete {:?}", change.before),
                TrackedKind::Replace => {
                    format!("replace {:?} with {:?}", change.before, change.after)
                }
                TrackedKind::Format => format!("format {:?}: {}", change.before, change.note),
            };
            lines.push(format!(
                "{} [{}] block {} by {}: {}",
                change.id,
                change.state.token(),
                change.block,
                change.author,
                detail
            ));
        }
        if self.changes.len() > max {
            lines.push(format!(
                "... and {} more change(s)",
                self.changes.len() - max
            ));
        }
        lines.push(
            "Pending changes keep the original text until accepted; nothing is applied silently."
                .into(),
        );
        lines
    }

    /// Labelled demo fixture (in-memory only; callers refuse
    /// to persist it).
    pub fn demo() -> TrackedChanges {
        let base = vec![
            "Quarterly report".to_string(),
            "Revenue grew this quarter.".to_string(),
            "Costs stayed flat.".to_string(),
            "Outlook is stable.".to_string(),
        ];
        let revised = vec![
            "Quarterly report".to_string(),
            "Revenue grew 12 percent this quarter.".to_string(),
            "Costs stayed flat.".to_string(),
            "Hiring resumes in spring.".to_string(),
            "Outlook is stable.".to_string(),
        ];
        let mut doc =
            TrackedChanges::redline("Quarterly report", "Ada", base, &revised, 1_700_000_000)
                .expect("demo redline is valid");
        let _ = doc.push_change(
            "Bo",
            TrackedKind::Format,
            0,
            "Quarterly report".into(),
            "Quarterly report".into(),
            "Heading 1, larger",
            1_700_000_100,
        );
        doc
    }

    pub fn encode(&self) -> String {
        let mut out = format!(
            "crabby-office-tracked-changes v1\ntitle: {}\n",
            esc(&self.title)
        );
        for block in &self.base {
            out.push_str(&format!("base: {}\n", esc(block)));
        }
        for c in &self.changes {
            out.push_str(&format!(
                "change: {}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                esc(&c.id),
                esc(&c.author),
                c.kind.token(),
                c.block,
                esc(&c.before),
                esc(&c.after),
                esc(&c.note),
                c.state.token(),
                c.created_unix
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<TrackedChanges, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-tracked-changes v1") {
            return Err("tracked-changes file has an unknown header".into());
        }
        let title = lines
            .next()
            .and_then(|l| l.strip_prefix("title: "))
            .ok_or("tracked-changes file has no title record")?;
        let mut base: Vec<String> = Vec::new();
        let mut raw_changes: Vec<String> = Vec::new();
        for line in lines {
            if let Some(block) = line.strip_prefix("base: ") {
                if !raw_changes.is_empty() {
                    return Err("tracked-changes base record after changes".into());
                }
                base.push(unesc(block)?);
            } else if let Some(change) = line.strip_prefix("change: ") {
                raw_changes.push(change.to_string());
            } else {
                return Err(format!(
                    "tracked-changes file has an unknown record {line:?}"
                ));
            }
        }
        let mut doc = TrackedChanges::new(&unesc(title)?, base)?;
        for raw in &raw_changes {
            let parts: Vec<&str> = raw.split('|').collect();
            if parts.len() != 9 {
                return Err(format!("tracked-change record {raw:?} is malformed"));
            }
            // Re-validate through push_change, then restore
            // the recorded id/state (ids must stay sequential).
            let expected = format!("chg-{}", doc.changes.len() + 1);
            if unesc(parts[0])? != expected {
                return Err(format!("tracked-change id out of sequence in {raw:?}"));
            }
            doc.push_change(
                &unesc(parts[1])?,
                TrackedKind::parse(parts[2])?,
                parts[3]
                    .parse()
                    .map_err(|_| format!("tracked-change record {raw:?} has a bad block"))?,
                unesc(parts[4])?,
                unesc(parts[5])?,
                &unesc(parts[6])?,
                parts[8]
                    .parse()
                    .map_err(|_| format!("tracked-change record {raw:?} has a bad time"))?,
            )?;
            let state = ChangeState::parse(parts[7])?;
            if let Some(last) = doc.changes.last_mut() {
                last.state = state;
            }
        }
        Ok(doc)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of tracked-changes file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in tracked-changes file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in tracked-changes file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "tracked-changes file is not UTF-8".to_string())
}

pub fn tracked_path(dir: &Path) -> PathBuf {
    dir.join(TRACKED_FILE)
}

pub fn load_tracked(dir: &Path) -> Result<Option<TrackedChanges>, String> {
    let path = tracked_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "tracked changes {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_TRACKED_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_TRACKED_BYTES {
        return Err(format!(
            "tracked-changes file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("tracked-changes file {} is not UTF-8", path.display()))?;
    TrackedChanges::decode(&text).map(Some)
}

pub fn save_tracked(dir: &Path, doc: &TrackedChanges) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = tracked_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "tracked changes {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".tracked-changes.tmp-{}-{}",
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
        f.write_all(doc.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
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

    fn doc() -> TrackedChanges {
        TrackedChanges::demo()
    }

    #[test]
    fn redline_pairs_replace_and_insert() {
        let d = doc();
        // replace revenue, insert hiring, format title.
        assert_eq!(d.changes.len(), 3);
        assert_eq!(d.pending_count(), 3);
        assert_eq!(d.authors(), vec!["Ada".to_string(), "Bo".to_string()]);
        assert!(d.lines(10).join("\n").contains("replace"));
        let same =
            TrackedChanges::redline("T", "Ada", vec!["a".into()], &["a".to_string()], 1).unwrap();
        assert_eq!(same.changes.len(), 0);
    }

    #[test]
    fn accept_reject_one_all_and_by_author() {
        let mut d = doc();
        d.resolve("chg-1", true).unwrap();
        assert!(d.resolve("chg-1", false).is_err(), "re-decide refuses");
        assert!(d.resolve("chg-99", true).is_err());
        assert_eq!(d.resolve_scope(Some("Bo"), false).unwrap(), 1);
        assert!(d.resolve_scope(Some("Bo"), true).is_err(), "none pending");
        assert_eq!(d.resolve_scope(None, true).unwrap(), 1);
        assert!(d.resolve_scope(None, true).is_err());
        let final_blocks = d.final_blocks();
        assert!(final_blocks.iter().any(|b| b.contains("12 percent")));
        assert!(final_blocks.iter().any(|b| b.contains("Hiring")));
    }

    #[test]
    fn rejecting_everything_reproduces_base() {
        let mut d = doc();
        let base = d.base.clone();
        d.resolve_scope(None, false).unwrap();
        assert_eq!(d.final_blocks(), base);
        // Pending also keeps the original.
        assert_eq!(doc().final_blocks(), base);
    }

    #[test]
    fn invalid_changes_refuse() {
        let mut d = TrackedChanges::new("T", vec!["a".into()]).unwrap();
        assert!(d
            .push_change("Ada", TrackedKind::Insert, 5, "".into(), "x".into(), "", 1)
            .is_err());
        assert!(d
            .push_change(
                "Ada",
                TrackedKind::Delete,
                0,
                "wrong".into(),
                "".into(),
                "",
                1
            )
            .is_err());
        assert!(d
            .push_change(
                "Ada",
                TrackedKind::Replace,
                0,
                "a".into(),
                "a".into(),
                "",
                1
            )
            .is_err());
        assert!(d
            .push_change("", TrackedKind::Delete, 0, "a".into(), "".into(), "", 1)
            .is_err());
        d.push_change("Ada", TrackedKind::Delete, 0, "a".into(), "".into(), "", 1)
            .unwrap();
        assert!(d
            .push_change("Bo", TrackedKind::Replace, 0, "a".into(), "b".into(), "", 1)
            .is_err());
        assert!(TrackedKind::parse("move").is_err());
    }

    #[test]
    fn encode_decode_round_trip_and_corrupt_refused() {
        let mut d = doc();
        d.resolve("chg-2", true).unwrap();
        assert_eq!(TrackedChanges::decode(&d.encode()).unwrap(), d);
        assert!(TrackedChanges::decode("nope\n").is_err());
        assert!(TrackedChanges::decode(&format!("{}junk\n", d.encode())).is_err());
    }

    #[test]
    fn persistence_strict_0600_and_symlink_refused() {
        let dir =
            std::env::temp_dir().join(format!("crabby-office-tracked-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_tracked(&dir).unwrap(), None);
        save_tracked(&dir, &doc()).unwrap();
        assert_eq!(load_tracked(&dir).unwrap(), Some(doc()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(tracked_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, doc().encode()).unwrap();
            fs::remove_file(tracked_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, tracked_path(&dir)).unwrap();
            assert!(load_tracked(&dir).is_err());
            assert!(save_tracked(&dir, &doc()).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
