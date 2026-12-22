//! Attachment integrity and housekeeping: content hashing,
//! verification, dedupe, body-reference scanning, orphan/missing
//! detection and storage accounting.
//!
//! Attachments are metadata on the note plus a file under the
//! store's attachment folder (see [`crate::model::Attachment`]).
//! This module is the layer that keeps the two honest: a file
//! whose bytes no longer match its recorded SHA-256 is reported,
//! identical content attached twice is one dedupe group, an
//! attachment no note body references is an orphan candidate, and
//! a body that embeds `![x](attachments/gone.png)` with no such
//! attachment is a broken reference — all computed from the store
//! plus a caller-supplied byte reader, so it is testable without
//! touching a real filesystem.

use crate::markdown::{parse_markdown, Block};
use crate::model::{Attachment, Id, Store};
use std::collections::BTreeMap;

/// Lowercase hex SHA-256 of `bytes` (foundation's audited
/// implementation; no new dependency).
pub fn sha256_hex(bytes: &[u8]) -> String {
    foundation::crypto::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Verify attachment bytes against the recorded hash/size.
/// `Unknown` when no hash was recorded (legacy attachments) —
/// never reported as verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Integrity {
    Verified,
    SizeMismatch { recorded: u64, actual: u64 },
    HashMismatch,
    Unknown,
}

pub fn verify(att: &Attachment, bytes: &[u8]) -> Integrity {
    if bytes.len() as u64 != att.size_bytes {
        return Integrity::SizeMismatch {
            recorded: att.size_bytes,
            actual: bytes.len() as u64,
        };
    }
    match &att.sha256_hex {
        Some(expected) if expected.eq_ignore_ascii_case(&sha256_hex(bytes)) => Integrity::Verified,
        Some(_) => Integrity::HashMismatch,
        None => Integrity::Unknown,
    }
}

/// Fill in a missing hash from the actual bytes (first-open
/// backfill for legacy attachments). Returns true if recorded.
pub fn backfill_hash(att: &mut Attachment, bytes: &[u8]) -> bool {
    if att.sha256_hex.is_some() || bytes.len() as u64 != att.size_bytes {
        return false;
    }
    att.sha256_hex = Some(sha256_hex(bytes));
    true
}

/// A safe on-disk file name for an attachment: strips path
/// separators and traversal, keeps a readable stem + extension,
/// never empty, never a dotfile. Collisions are the caller's to
/// resolve with [`dedupe_file_name`].
pub fn safe_file_name(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .trim_start_matches('.');
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').trim().to_string();
    if cleaned.is_empty() {
        "attachment".to_string()
    } else {
        cleaned
    }
}

/// `name.png` -> `name.png`, `name (2).png`, `name (3).png`, ...
/// against the set of names already taken in the folder.
pub fn dedupe_file_name(name: &str, taken: &[String]) -> String {
    if !taken.iter().any(|t| t == name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.to_string(), String::new()),
    };
    for n in 2.. {
        let candidate = format!("{stem} ({n}){ext}");
        if !taken.iter().any(|t| t == &candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Markdown link destination for a store-relative path. Paths
/// with spaces or parens (every deduped name: `map (2).png`)
/// use the angle-bracket form so Notes' own parser — and any
/// CommonMark reader — recovers the exact path instead of
/// truncating at the first space. Characters that would break
/// even the angle form are percent-encoded.
pub(crate) fn markdown_destination(path: &str) -> String {
    if path
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '\\'))
    {
        let encoded = path
            .replace('\\', "%5C")
            .replace('<', "%3C")
            .replace('>', "%3E")
            .replace('\n', "%0A")
            .replace('\r', "%0D");
        format!("<{encoded}>")
    } else {
        path.to_string()
    }
}

/// Markdown embed for an attachment: image syntax for images,
/// a plain link otherwise. Path is the store-relative path.
pub fn embed_markdown(att: &Attachment) -> String {
    let label: String = att
        .file_name
        .chars()
        .flat_map(|c| {
            if matches!(c, '\\' | '[' | ']') {
                vec!['\\', c]
            } else {
                vec![c]
            }
        })
        .collect();
    let dest = markdown_destination(&att.relative_path);
    if att.is_image() {
        format!("![{label}]({dest})")
    } else {
        format!("[{label}]({dest})")
    }
}

/// Attachment paths a note body references (image blocks, inline
/// images and links whose target looks like an attachment path).
pub fn referenced_paths(body: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |src: &str| {
        let src = src.trim();
        if (src.starts_with("attachments/") || !src.contains("://"))
            && !src.starts_with("note:")
            && !src.starts_with('#')
            && !src.is_empty()
            && !out.iter().any(|p| p == src)
        {
            out.push(src.to_string());
        }
    };
    for block in parse_markdown(body) {
        match block {
            Block::Image { src, .. } => push(&src),
            Block::Heading { spans, .. }
            | Block::Paragraph { spans }
            | Block::Bullet { spans, .. }
            | Block::Ordered { spans, .. }
            | Block::Checkbox { spans, .. }
            | Block::Quote { spans } => {
                for span in spans {
                    if let Some(link) = &span.link {
                        if span.image || link.starts_with("attachments/") {
                            push(link);
                        }
                    }
                }
            }
            Block::Table { header, rows, .. } => {
                for cell in header.iter().chain(rows.iter().flatten()) {
                    for span in cell {
                        if let Some(link) = &span.link {
                            if span.image || link.starts_with("attachments/") {
                                push(link);
                            }
                        }
                    }
                }
            }
            Block::Code { .. } | Block::Rule => {}
        }
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachmentReport {
    pub total_attachments: usize,
    pub total_bytes: u64,
    /// Bytes saved if each dedupe group kept one copy.
    pub duplicate_bytes: u64,
    /// Groups of attachment ids with identical recorded hashes.
    pub duplicate_groups: Vec<Vec<Id>>,
    /// Attachments no note body references (safe-to-review list;
    /// never auto-deleted).
    pub orphans: Vec<Id>,
    /// `(note_id, path)` body references with no attachment.
    pub missing_references: Vec<(Id, String)>,
    /// Attachments without a recorded hash (cannot verify).
    pub unverifiable: Vec<Id>,
}

impl AttachmentReport {
    pub fn summary(&self) -> String {
        format!(
            "{} attachments, {} ({} duplicate, {} orphan, {} missing, {} unverifiable)",
            self.total_attachments,
            crate::model::human_size(self.total_bytes),
            self.duplicate_groups.len(),
            self.orphans.len(),
            self.missing_references.len(),
            self.unverifiable.len(),
        )
    }
}

/// Audit every attachment in the store (all notes, including
/// archived/trashed — their files still occupy disk).
pub fn audit(store: &Store) -> AttachmentReport {
    let mut report = AttachmentReport::default();
    let mut by_hash: BTreeMap<String, Vec<(Id, u64)>> = BTreeMap::new();
    for note in &store.notes {
        let referenced = referenced_paths(&note.body);
        for att in &note.attachments {
            report.total_attachments += 1;
            report.total_bytes += att.size_bytes;
            match &att.sha256_hex {
                Some(hash) => by_hash
                    .entry(hash.to_ascii_lowercase())
                    .or_default()
                    .push((att.id, att.size_bytes)),
                None => report.unverifiable.push(att.id),
            }
            if !referenced.iter().any(|p| p == &att.relative_path) {
                report.orphans.push(att.id);
            }
        }
        for path in referenced {
            if !note.attachments.iter().any(|a| a.relative_path == path) {
                report.missing_references.push((note.id, path));
            }
        }
    }
    for group in by_hash.values() {
        if group.len() > 1 {
            report.duplicate_bytes += group[1..].iter().map(|(_, size)| size).sum::<u64>();
            report
                .duplicate_groups
                .push(group.iter().map(|(id, _)| *id).collect());
        }
    }
    report
}

/// Per-notebook / unfiled storage accounting, largest first.
pub fn storage_by_notebook(store: &Store) -> Vec<(Option<Id>, u64, usize)> {
    let mut map: BTreeMap<Option<Id>, (u64, usize)> = BTreeMap::new();
    for note in &store.notes {
        let entry = map.entry(note.notebook_id).or_default();
        for att in &note.attachments {
            entry.0 += att.size_bytes;
            entry.1 += 1;
        }
    }
    let mut out: Vec<(Option<Id>, u64, usize)> =
        map.into_iter().map(|(k, (b, n))| (k, b, n)).collect();
    out.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

/// Would adding `incoming_bytes` exceed `quota_bytes`?
/// `None` quota = unlimited.
pub fn quota_exceeded(store: &Store, quota_bytes: Option<u64>, incoming_bytes: u64) -> bool {
    match quota_bytes {
        None => false,
        Some(quota) => audit(store).total_bytes + incoming_bytes > quota,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn att(id: Id, name: &str, bytes: &[u8], path: &str) -> Attachment {
        Attachment {
            id,
            file_name: name.into(),
            mime: Attachment::guess_mime(name).into(),
            size_bytes: bytes.len() as u64,
            sha256_hex: Some(sha256_hex(bytes)),
            relative_path: path.into(),
        }
    }

    #[test]
    fn verify_and_backfill() {
        let a = att(1, "x.png", b"hello", "attachments/x.png");
        assert_eq!(verify(&a, b"hello"), Integrity::Verified);
        assert_eq!(verify(&a, b"hellx"), Integrity::HashMismatch);
        assert!(matches!(verify(&a, b"hi"), Integrity::SizeMismatch { .. }));
        let mut legacy = a.clone();
        legacy.sha256_hex = None;
        assert_eq!(verify(&legacy, b"hello"), Integrity::Unknown);
        assert!(backfill_hash(&mut legacy, b"hello"));
        assert_eq!(verify(&legacy, b"hello"), Integrity::Verified);
        // Known SHA-256 test vector.
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn safe_names_and_dedupe() {
        assert_eq!(safe_file_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_file_name("C:\\Users\\x\\a b?.png"), "a b-.png");
        assert_eq!(safe_file_name("..."), "attachment");
        assert_eq!(safe_file_name(".hidden"), "hidden");
        let taken = vec!["a.png".to_string(), "a (2).png".to_string()];
        assert_eq!(dedupe_file_name("a.png", &taken), "a (3).png");
        assert_eq!(dedupe_file_name("b.png", &taken), "b.png");
        assert_eq!(dedupe_file_name("README", &["README".into()]), "README (2)");
    }

    #[test]
    fn audit_finds_dupes_orphans_missing() {
        let mut s = Store::new();
        let nb = s.create_notebook("Work", 0);
        let n1 = s.create_note(
            "One",
            "![chart](attachments/chart.png)\n\n[spec](attachments/spec.pdf)\n\n![gone](attachments/gone.png)\n",
            Some(nb),
            100,
        );
        let chart = att(0, "chart.png", b"chart-bytes", "attachments/chart.png");
        let id1 = s
            .add_attachment(
                n1,
                "chart.png",
                chart.size_bytes,
                chart.sha256_hex.clone(),
                "attachments/chart.png",
                100,
            )
            .unwrap();
        let id2 = s
            .add_attachment(
                n1,
                "spec.pdf",
                4,
                Some(sha256_hex(b"spec")),
                "attachments/spec.pdf",
                100,
            )
            .unwrap();
        // Same bytes as chart, different note, unreferenced.
        let n2 = s.create_note("Two", "no embeds", None, 200);
        let id3 = s
            .add_attachment(
                n2,
                "chart-copy.png",
                chart.size_bytes,
                chart.sha256_hex.clone(),
                "attachments/chart-copy.png",
                200,
            )
            .unwrap();
        let id4 = s
            .add_attachment(n2, "legacy.bin", 10, None, "attachments/legacy.bin", 200)
            .unwrap();
        let report = audit(&s);
        assert_eq!(report.total_attachments, 4);
        assert_eq!(report.duplicate_groups, vec![vec![id1, id3]]);
        assert_eq!(report.duplicate_bytes, chart.size_bytes);
        assert!(report.orphans.contains(&id3));
        assert!(report.orphans.contains(&id4));
        assert!(!report.orphans.contains(&id1));
        assert!(!report.orphans.contains(&id2));
        assert_eq!(
            report.missing_references,
            vec![(n1, "attachments/gone.png".to_string())]
        );
        assert_eq!(report.unverifiable, vec![id4]);
        assert!(quota_exceeded(&s, Some(report.total_bytes), 1));
        assert!(!quota_exceeded(&s, None, u64::MAX / 2));
        let storage = storage_by_notebook(&s);
        // Largest first: unfiled (chart copy + legacy) beats Work.
        assert_eq!(storage[0].0, None);
        assert!(storage
            .iter()
            .any(|(nb_id, bytes, n)| *nb_id == Some(nb) && *bytes == 15 && *n == 2));
        assert_eq!(
            embed_markdown(&chart),
            "![chart.png](attachments/chart.png)"
        );
    }
}
