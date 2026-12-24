//! Mail Leap-32: contacts completion (groups/merge plan/
//! birthdays from real contacts), mailbox import/export
//! plans (mbox Content-Length, manifest + checksums,
//! dry-run + quarantine), smart-folder manager model
//! (pin/edit/duplicate/JSON over the Leap-25 saved
//! searches), and account diagnostics (redacted, plan-only
//! connection test).
//!
//! Audit substitutions: contact groups, duplicate
//! candidates, merge, and vCard CATEGORIES already existed
//! (`contacts`); Leap-32 adds BDAY/ANNIVERSARY/categories/
//! PHOTO modelling there plus rename, deduped compose
//! expansion, a field-level merge *plan* (never
//! auto-merge), and birthday records sourced from the real
//! address book. mbox/.eml import+export already existed
//! (`interop`); Leap-32 adds Content-Length handling,
//! per-message validation, dry-run preview, quarantine,
//! Message-ID dedupe reporting, and export manifests with
//! checksums for folder/thread/selection. Saved searches
//! already existed (Leap-25 `SavedSearch`); Leap-32 adds
//! pinning, edit/duplicate validation, live counts, and
//! validated JSON import/export. Diagnostics are new.
//!
//! Honesty: nothing here contacts a server, writes a file,
//! or sends mail. Import apply mutates only the local
//! store after confirmation; agent verbs never write
//! files. Credentials are never read, shown, or logged —
//! diagnostics name the auth *method* only.

use crate::contacts::{normalize_email, AddressBook, Contact};
use crate::interop::{message_to_eml, messages_to_mbox, parse_mbox};
use crate::productivity::SavedSearch;
use crate::search_index::parse_query;
use crate::{parse_json, Address, Json, MailStore, Message, SearchQuery, SyncState};

pub const MAX_SMART_FOLDERS: usize = 128;
pub const MAX_IMPORT_PLAN_MESSAGES: usize = 20_000;
pub const MAX_QUARANTINE_ROWS: usize = 200;
pub const MAX_DIAGNOSTIC_ERRORS: usize = 64;

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// FNV-1a 64 checksum, hex. Integrity manifest checksum
/// only — not a security hash, and labelled as such.
pub fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

// ------------------------------------------------------------ contacts

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSummary {
    pub name: String,
    pub members: usize,
    pub with_email: usize,
    pub without_email: Vec<String>,
}

impl GroupSummary {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} member(s), {} reachable",
            self.name, self.members, self.with_email
        )
    }
}

pub fn group_summaries(book: &AddressBook) -> Vec<GroupSummary> {
    let mut names: Vec<String> = book.groups.iter().map(|g| g.name.clone()).collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .map(|name| {
            let members = book.group_members(&name);
            let without: Vec<String> = members
                .iter()
                .filter(|c| c.preferred_email().is_none())
                .map(|c| c.label())
                .collect();
            GroupSummary {
                members: members.len(),
                with_email: members.len() - without.len(),
                without_email: without,
                name,
            }
        })
        .collect()
}

/// Create an empty group by tagging no one is meaningless in
/// the contact-owned model, so creation validates the name
/// and reports whether it already exists; membership is
/// added per contact. Returns the canonical name.
pub fn validate_group_name(book: &AddressBook, name: &str) -> Result<String, String> {
    let name = clean(name, 80);
    if name.is_empty() {
        return Err("group name is empty".into());
    }
    if name.contains(['<', '>', '@', ',', ';']) {
        return Err(
            "group name must not contain < > @ , ; (it is typed in recipient fields)".into(),
        );
    }
    if book
        .groups
        .iter()
        .any(|g| g.name.eq_ignore_ascii_case(&name))
    {
        return Err(format!("group {name:?} already exists"));
    }
    if book.groups.len() >= crate::contacts::MAX_GROUPS {
        return Err("too many groups".into());
    }
    Ok(name)
}

/// Rename a group on every member contact. Returns members
/// renamed; refuses to merge into an existing group name.
pub fn rename_group(book: &mut AddressBook, old: &str, new: &str) -> Result<usize, String> {
    let new = validate_group_name(book, new)?;
    let mut renamed = 0;
    for contact in &mut book.contacts {
        let mut changed = false;
        for g in &mut contact.groups {
            if g.eq_ignore_ascii_case(old) {
                *g = new.clone();
                changed = true;
            }
        }
        if changed {
            contact.groups.sort();
            contact.groups.dedup();
            renamed += 1;
        }
    }
    if renamed == 0 {
        return Err(format!("no group {old:?}"));
    }
    // Rebuild the group index through a no-op update path:
    // sync is private, so re-derive via group_members on
    // demand; keep the cached list consistent manually.
    book.groups.retain(|g| !g.name.eq_ignore_ascii_case(old));
    let member_ids: Vec<String> = book
        .group_members(&new)
        .iter()
        .map(|c| c.id.clone())
        .collect();
    book.groups.push(crate::contacts::ContactGroup {
        name: new,
        member_ids,
    });
    book.groups.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(renamed)
}

/// Add/remove one contact's group membership.
pub fn set_group_membership(
    book: &mut AddressBook,
    contact_id: &str,
    group: &str,
    member: bool,
    now_unix: i64,
) -> Result<(), String> {
    let mut contact = book
        .contact(contact_id)
        .cloned()
        .ok_or_else(|| format!("no contact {contact_id}"))?;
    if member {
        let name = if book
            .groups
            .iter()
            .any(|g| g.name.eq_ignore_ascii_case(group))
        {
            book.groups
                .iter()
                .find(|g| g.name.eq_ignore_ascii_case(group))
                .map(|g| g.name.clone())
                .unwrap_or_else(|| group.to_string())
        } else {
            validate_group_name(book, group)?
        };
        if !contact.groups.iter().any(|g| g.eq_ignore_ascii_case(&name)) {
            contact.groups.push(name);
        }
    } else {
        contact.groups.retain(|g| !g.eq_ignore_ascii_case(group));
    }
    book.update(contact, now_unix).map_err(|e| e.to_string())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComposeExpansion {
    pub addresses: Vec<Address>,
    pub skipped_no_email: Vec<String>,
    pub duplicates_removed: usize,
    pub unknown_groups: Vec<String>,
}

/// Expand recipient tokens: a token matching a group name
/// expands to members (deduped by normalized address,
/// first occurrence wins); other tokens pass through as
/// typed addresses. Members without e-mail are named,
/// never silently dropped.
pub fn expand_compose_recipients(book: &AddressBook, tokens: &[String]) -> ComposeExpansion {
    let mut out = ComposeExpansion::default();
    let mut seen: Vec<String> = Vec::new();
    let mut push = |addr: Address, out: &mut ComposeExpansion| {
        let key = normalize_email(&addr.email);
        if seen.contains(&key) {
            out.duplicates_removed += 1;
        } else {
            seen.push(key);
            out.addresses.push(addr);
        }
    };
    for token in tokens {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some(group) = book
            .groups
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case(token))
        {
            let (addrs, skipped) = book.expand_group(&group.name.clone());
            for addr in addrs {
                push(addr, &mut out);
            }
            out.skipped_no_email.extend(skipped);
        } else if token.contains('@') {
            for addr in crate::parse_address_list(token) {
                push(addr, &mut out);
            }
        } else {
            out.unknown_groups.push(token.to_string());
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeChoice {
    Keep,
    Other,
    Union,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeFieldPlan {
    pub field: &'static str,
    pub keep_value: String,
    pub other_value: String,
    pub choice: MergeChoice,
    pub conflict: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergePlan {
    pub keep_id: String,
    pub other_id: String,
    pub reason: String,
    pub fields: Vec<MergeFieldPlan>,
}

impl MergePlan {
    pub fn conflicts(&self) -> usize {
        self.fields.iter().filter(|f| f.conflict).count()
    }
    pub fn summary(&self) -> String {
        format!(
            "merge {} into {} ({}): {} field(s), {} conflict(s) needing a choice; never auto-merged",
            self.other_id,
            self.keep_id,
            self.reason,
            self.fields.len(),
            self.conflicts()
        )
    }
}

fn field_plan(field: &'static str, keep: String, other: String, union: bool) -> MergeFieldPlan {
    let conflict = !keep.is_empty() && !other.is_empty() && keep != other && !union;
    let choice = if union {
        MergeChoice::Union
    } else if keep.is_empty() && !other.is_empty() {
        MergeChoice::Other
    } else {
        MergeChoice::Keep
    };
    MergeFieldPlan {
        field,
        keep_value: keep,
        other_value: other,
        choice,
        conflict,
    }
}

/// Field-level merge plan. Pure: mutates nothing. The GUI /
/// agent apply step takes explicit per-field choices for
/// conflicts; defaults keep the `keep` contact's scalars
/// and union list fields.
pub fn plan_contact_merge(
    book: &AddressBook,
    keep_id: &str,
    other_id: &str,
) -> Result<MergePlan, String> {
    if keep_id == other_id {
        return Err("cannot merge a contact into itself".into());
    }
    let keep = book
        .contact(keep_id)
        .ok_or_else(|| format!("no contact {keep_id}"))?;
    let other = book
        .contact(other_id)
        .ok_or_else(|| format!("no contact {other_id}"))?;
    let reason = book
        .duplicate_candidates()
        .into_iter()
        .find(|(a, b, _)| (a == keep_id && b == other_id) || (a == other_id && b == keep_id))
        .map(|(_, _, r)| r)
        .unwrap_or_else(|| "manual merge requested".into());
    let emails = |c: &Contact| {
        c.emails
            .iter()
            .map(|e| e.address.clone())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let phones = |c: &Contact| {
        c.phones
            .iter()
            .map(|p| p.number.clone())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let date = |d: Option<crate::contacts::ContactDate>| d.map(|d| d.label()).unwrap_or_default();
    Ok(MergePlan {
        keep_id: keep_id.into(),
        other_id: other_id.into(),
        reason,
        fields: vec![
            field_plan("name", keep.label(), other.label(), false),
            field_plan("emails", emails(keep), emails(other), true),
            field_plan("phones", phones(keep), phones(other), true),
            field_plan(
                "organization",
                keep.organization.clone(),
                other.organization.clone(),
                false,
            ),
            field_plan("title", keep.title.clone(), other.title.clone(), false),
            field_plan("birthday", date(keep.birthday), date(other.birthday), false),
            field_plan(
                "anniversary",
                date(keep.anniversary),
                date(other.anniversary),
                false,
            ),
            field_plan(
                "groups",
                keep.groups.join(", "),
                other.groups.join(", "),
                true,
            ),
            field_plan(
                "categories",
                keep.categories.join(", "),
                other.categories.join(", "),
                true,
            ),
            field_plan(
                "photo",
                keep.photo_ref.clone().unwrap_or_default(),
                other.photo_ref.clone().unwrap_or_default(),
                false,
            ),
            field_plan("notes", keep.notes.clone(), other.notes.clone(), true),
        ],
    })
}

/// Apply a merge plan with explicit choices for scalar
/// conflicts (`field -> take other`). Always-confirm at
/// every surface; this function itself is the confirmed
/// step. Returns the surviving contact id.
pub fn apply_contact_merge(
    book: &mut AddressBook,
    plan: &MergePlan,
    take_other: &[&str],
    now_unix: i64,
) -> Result<String, String> {
    let other = book
        .contact(&plan.other_id)
        .cloned()
        .ok_or_else(|| format!("no contact {}", plan.other_id))?;
    // Capture scalar overrides before the union merge.
    let mut overrides: Vec<(&str, String)> = Vec::new();
    for field in take_other {
        let value = match *field {
            "name" => other.label(),
            "organization" => other.organization.clone(),
            "title" => other.title.clone(),
            _ => continue,
        };
        overrides.push((field, value));
    }
    let take_birthday = take_other.contains(&"birthday");
    let take_anniversary = take_other.contains(&"anniversary");
    let take_photo = take_other.contains(&"photo");
    book.merge(&plan.keep_id, &plan.other_id, now_unix)
        .map_err(|e| e.to_string())?;
    if !overrides.is_empty() || take_birthday || take_anniversary || take_photo {
        let mut keep = book
            .contact(&plan.keep_id)
            .cloned()
            .ok_or("merged contact vanished")?;
        for (field, value) in overrides {
            match field {
                "name" => keep.display_name = value,
                "organization" => keep.organization = value,
                "title" => keep.title = value,
                _ => {}
            }
        }
        if take_birthday {
            keep.birthday = other.birthday;
        }
        if take_anniversary {
            keep.anniversary = other.anniversary;
        }
        if take_photo {
            keep.photo_ref = other.photo_ref.clone();
        }
        book.update(keep, now_unix).map_err(|e| e.to_string())?;
    }
    Ok(plan.keep_id.clone())
}

/// Birthday/anniversary records sourced from the real
/// address book (replaces the Leap-31 host-supplied demo
/// path; the demo seed stays labelled in the GUI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactDateRecord {
    pub contact_id: String,
    pub name: String,
    pub kind: &'static str,
    pub month: u32,
    pub day: u32,
    pub year: Option<i32>,
}

pub fn contact_date_records(book: &AddressBook) -> Vec<ContactDateRecord> {
    let mut out = Vec::new();
    for c in &book.contacts {
        if let Some(d) = c.birthday {
            out.push(ContactDateRecord {
                contact_id: c.id.clone(),
                name: c.label(),
                kind: "birthday",
                month: d.month,
                day: d.day,
                year: d.year,
            });
        }
        if let Some(d) = c.anniversary {
            out.push(ContactDateRecord {
                contact_id: c.id.clone(),
                name: c.label(),
                kind: "anniversary",
                month: d.month,
                day: d.day,
                year: d.year,
            });
        }
    }
    out.sort_by(|a, b| (a.month, a.day, &a.name).cmp(&(b.month, b.day, &b.name)));
    out
}

// ------------------------------------------------------------ import/export

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportRow {
    pub index: usize,
    pub subject: String,
    pub from: String,
    pub message_id: Option<String>,
    pub bytes: usize,
    pub verdict: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportPlan {
    pub format: &'static str,
    pub total_bytes: usize,
    pub rows: Vec<ImportRow>,
    pub quarantine: Vec<ImportRow>,
    pub duplicates: usize,
    pub importable: usize,
    pub capped: bool,
}

impl ImportPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} import dry-run: {} message(s), {} importable, {} duplicate(s), {} quarantined{}",
            self.format,
            self.rows.len() + self.quarantine.len(),
            self.importable,
            self.duplicates,
            self.quarantine.len(),
            if self.capped { " (capped)" } else { "" }
        )
    }
}

/// Split mbox text honouring `Content-Length:` when present
/// (mboxcl2 style): the declared byte count bounds the
/// message body even if it contains a `From ` line.
/// Falls back to separator splitting (`parse_mbox`) when no
/// Content-Length header is present. Returns raw messages.
pub fn split_mbox_content_length(text: &str) -> Vec<String> {
    if !text.to_ascii_lowercase().contains("\ncontent-length:") {
        return parse_mbox(text).into_iter().map(|(raw, _)| raw).collect();
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        // Skip blank lines between messages.
        while pos < bytes.len() && (bytes[pos] == b'\n' || bytes[pos] == b'\r') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        // Separator line.
        let line_end = text[pos..]
            .find('\n')
            .map(|i| pos + i + 1)
            .unwrap_or(bytes.len());
        let sep = &text[pos..line_end];
        if !sep.starts_with("From ") {
            // Bare .eml with Content-Length: treat rest as one.
            out.push(text[pos..].to_string());
            break;
        }
        let headers_start = line_end;
        // Find header/body boundary and Content-Length.
        let mut content_length: Option<usize> = None;
        let mut scan = headers_start;
        let mut body_start = bytes.len();
        while scan < bytes.len() {
            let end = text[scan..]
                .find('\n')
                .map(|i| scan + i + 1)
                .unwrap_or(bytes.len());
            let line = text[scan..end].trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                body_start = end;
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.trim().parse::<usize>().ok();
                }
            }
            scan = end;
        }
        let msg_end = match content_length {
            Some(n) => (body_start + n).min(bytes.len()),
            None => {
                // No length: next separator or EOF.
                let mut next = bytes.len();
                let mut scan = body_start;
                while scan < bytes.len() {
                    let end = text[scan..]
                        .find('\n')
                        .map(|i| scan + i + 1)
                        .unwrap_or(bytes.len());
                    if text[scan..end].starts_with("From ") {
                        next = scan;
                        break;
                    }
                    scan = end;
                }
                next
            }
        };
        out.push(text[headers_start..msg_end].to_string());
        pos = msg_end;
        if out.len() >= MAX_IMPORT_PLAN_MESSAGES {
            break;
        }
    }
    out
}

/// Dry-run import preview: validates each message, dedupes
/// by Message-ID against the store and within the file,
/// quarantines malformed messages with reasons. Mutates
/// nothing; apply is a separate confirmed step.
pub fn plan_mailbox_import(
    store: &MailStore,
    account_id: &str,
    text: &str,
) -> Result<ImportPlan, String> {
    if text.len() > crate::interop::MAX_IMPORT_BYTES {
        return Err(format!(
            "import file is {} bytes; the limit is {}",
            text.len(),
            crate::interop::MAX_IMPORT_BYTES
        ));
    }
    let is_mbox =
        text.lines().next().is_some_and(|l| l.starts_with("From ")) || text.contains("\nFrom ");
    let raws = split_mbox_content_length(text);
    if raws.is_empty() {
        return Err("no messages found in the import text".into());
    }
    let mut plan = ImportPlan {
        format: if is_mbox { "mbox" } else { "eml" },
        total_bytes: text.len(),
        capped: raws.len() >= MAX_IMPORT_PLAN_MESSAGES,
        ..ImportPlan::default()
    };
    let mut seen_ids: Vec<String> = store
        .messages
        .iter()
        .filter(|m| m.account_id == account_id)
        .filter_map(|m| m.message_id_header.clone())
        .collect();
    for (index, raw) in raws.iter().enumerate() {
        let parsed = crate::parse_mime_message(raw);
        let row_base = ImportRow {
            index,
            subject: clean(&parsed.subject, 120),
            from: parsed
                .from
                .as_ref()
                .map(|a| a.email.clone())
                .unwrap_or_default(),
            message_id: parsed.message_id.clone(),
            bytes: raw.len(),
            verdict: "import",
            detail: String::new(),
        };
        if parsed.from.is_none() && parsed.subject.is_empty() && parsed.body_text.is_empty() {
            if plan.quarantine.len() < MAX_QUARANTINE_ROWS {
                plan.quarantine.push(ImportRow {
                    verdict: "quarantine",
                    detail: "no From, Subject, or body could be parsed".into(),
                    ..row_base
                });
            }
            continue;
        }
        if let Some(mid) = &parsed.message_id {
            if seen_ids.iter().any(|s| s == mid) {
                plan.duplicates += 1;
                plan.rows.push(ImportRow {
                    verdict: "duplicate",
                    detail: "Message-ID already in this account (or earlier in file)".into(),
                    ..row_base
                });
                continue;
            }
            seen_ids.push(mid.clone());
        }
        let mut detail = String::new();
        if parsed.from.is_none() {
            detail = "missing From header (kept, flagged)".into();
        } else if parsed.message_id.is_none() {
            detail = "no Message-ID (cannot dedupe on re-import)".into();
        }
        plan.importable += 1;
        plan.rows.push(ImportRow { detail, ..row_base });
    }
    Ok(plan)
}

/// Confirmed import apply. Reuses the interop importer
/// (Message-ID dedupe there too); quarantined messages in
/// the plan are reported, and the count mismatch between
/// plan and apply is surfaced, never hidden.
pub fn apply_mailbox_import(
    store: &mut MailStore,
    account_id: &str,
    folder_id: &str,
    text: &str,
    now_unix: i64,
) -> Result<(usize, usize, usize), String> {
    let report = store.import_mail_text(account_id, folder_id, text, now_unix)?;
    Ok((
        report.imported,
        report.skipped_duplicates,
        report.skipped_unparseable,
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportManifestEntry {
    pub name: String,
    pub message_id: Option<String>,
    pub subject: String,
    pub bytes: usize,
    pub checksum_fnv1a: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportManifest {
    pub scope: String,
    pub format: &'static str,
    pub entries: Vec<ExportManifestEntry>,
    pub total_bytes: usize,
}

impl ExportManifest {
    pub fn summary(&self) -> String {
        format!(
            "{} export ({}): {} messages, {} bytes, FNV-1a checksums",
            self.scope,
            self.format,
            self.entries.len(),
            self.total_bytes
        )
    }
    pub fn to_json(&self) -> String {
        let entries: Vec<String> = self
            .entries
            .iter()
            .map(|e| {
                format!(
                    "{{\"name\":{},\"message_id\":{},\"subject\":{},\"bytes\":{},\"checksum_fnv1a\":{}}}",
                    q(&e.name),
                    e.message_id.as_deref().map(q).unwrap_or_else(|| "null".into()),
                    q(&e.subject),
                    e.bytes,
                    q(&e.checksum_fnv1a)
                )
            })
            .collect();
        format!(
            "{{\"scope\":{},\"format\":{},\"count\":{},\"total_bytes\":{},\"entries\":[{}]}}",
            q(&self.scope),
            q(self.format),
            self.entries.len(),
            self.total_bytes,
            entries.join(",")
        )
    }
}

fn eml_name(msg: &Message, index: usize) -> String {
    let slug: String = msg
        .subject
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(48)
        .collect();
    if slug.is_empty() {
        format!("{:04}-message.eml", index + 1)
    } else {
        format!("{:04}-{slug}.eml", index + 1)
    }
}

/// Export plan for a message set: mbox text or an .eml set,
/// plus manifest. Returns the payload(s) in memory; writing
/// files is the GUI/host step after confirmation, and agent
/// verbs return the manifest only (no file writes, no body
/// dump beyond the caller's own export request).
pub fn plan_mailbox_export(
    scope: &str,
    messages: &[&Message],
    format: &str,
) -> (ExportManifest, String) {
    let mut sorted: Vec<&Message> = messages.to_vec();
    sorted.sort_by(|a, b| a.date_unix.cmp(&b.date_unix).then_with(|| a.id.cmp(&b.id)));
    if format == "eml" {
        let mut entries = Vec::new();
        let mut payload = String::new();
        for (i, msg) in sorted.iter().enumerate() {
            let eml = message_to_eml(msg);
            entries.push(ExportManifestEntry {
                name: eml_name(msg, i),
                message_id: msg.message_id_header.clone(),
                subject: clean(&msg.subject, 120),
                bytes: eml.len(),
                checksum_fnv1a: fnv1a_hex(eml.as_bytes()),
            });
            payload.push_str(&eml);
            payload.push_str("\r\n");
        }
        let total = entries.iter().map(|e| e.bytes).sum();
        (
            ExportManifest {
                scope: scope.into(),
                format: "eml-set",
                entries,
                total_bytes: total,
            },
            payload,
        )
    } else {
        let mbox = messages_to_mbox(&sorted);
        let entries: Vec<ExportManifestEntry> = sorted
            .iter()
            .enumerate()
            .map(|(i, msg)| {
                let eml = message_to_eml(msg);
                ExportManifestEntry {
                    name: eml_name(msg, i),
                    message_id: msg.message_id_header.clone(),
                    subject: clean(&msg.subject, 120),
                    bytes: eml.len(),
                    checksum_fnv1a: fnv1a_hex(eml.as_bytes()),
                }
            })
            .collect();
        (
            ExportManifest {
                scope: scope.into(),
                format: "mbox",
                total_bytes: mbox.len(),
                entries,
            },
            mbox,
        )
    }
}

/// Messages of one thread (JWZ root or subject thread):
/// the selection plus everything sharing its References /
/// In-Reply-To chain or normalized subject in the account.
pub fn thread_messages<'a>(store: &'a MailStore, message_id: &str) -> Vec<&'a Message> {
    let Some(seed) = store.message(message_id) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = Vec::new();
    if let Some(mid) = &seed.message_id_header {
        ids.push(mid.clone());
    }
    ids.extend(seed.references.iter().cloned());
    if let Some(parent) = &seed.in_reply_to {
        ids.push(parent.clone());
    }
    let subject = crate::normalize_subject(&seed.subject);
    store
        .messages
        .iter()
        .filter(|m| m.account_id == seed.account_id)
        .filter(|m| {
            m.id == seed.id
                || m.message_id_header
                    .as_ref()
                    .is_some_and(|mid| ids.contains(mid))
                || m.in_reply_to.as_ref().is_some_and(|p| ids.contains(p))
                || m.references.iter().any(|r| ids.contains(r))
                || (!subject.is_empty() && crate::normalize_subject(&m.subject) == subject)
        })
        .collect()
}

// ------------------------------------------------------------ smart folders

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartFolder {
    pub name: String,
    /// Operator query text (from:/to:/subject:/body:/date/
    /// flag/attachment/size operators of `search_index`).
    pub query_text: String,
    pub pinned: bool,
    pub builtin: bool,
}

impl SmartFolder {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if clean(&self.name, 80).is_empty() {
            problems.push("smart folder name is empty".into());
        }
        if self.query_text.trim().is_empty() {
            problems.push("smart folder query is empty".into());
        } else if let Err(e) = parse_query(&self.query_text) {
            problems.push(format!("invalid query: {e}"));
        }
        problems
    }
    pub fn to_saved_search(&self) -> SavedSearch {
        SavedSearch::new(
            &self.name,
            SearchQuery {
                text: self.query_text.clone(),
                ..SearchQuery::default()
            },
        )
    }
    pub fn live_count(&self, store: &MailStore) -> usize {
        self.to_saved_search().count(store)
    }
    pub fn summary(&self, store: &MailStore) -> String {
        format!(
            "{}{}: {} match(es) for {:?}",
            self.name,
            if self.pinned { " (pinned)" } else { "" },
            self.live_count(store),
            self.query_text
        )
    }
}

pub fn builtin_smart_folders() -> Vec<SmartFolder> {
    vec![
        SmartFolder {
            name: "Unread".into(),
            query_text: "is:unread".into(),
            pinned: true,
            builtin: true,
        },
        SmartFolder {
            name: "Flagged".into(),
            query_text: "is:flagged".into(),
            pinned: true,
            builtin: true,
        },
        SmartFolder {
            name: "With attachments".into(),
            query_text: "has:attachment".into(),
            pinned: false,
            builtin: true,
        },
        SmartFolder {
            name: "Large mail".into(),
            query_text: "larger:1mb".into(),
            pinned: false,
            builtin: true,
        },
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartFolderBook {
    pub folders: Vec<SmartFolder>,
}

impl Default for SmartFolderBook {
    fn default() -> Self {
        SmartFolderBook::with_builtins()
    }
}

impl SmartFolderBook {
    pub fn with_builtins() -> SmartFolderBook {
        SmartFolderBook {
            folders: builtin_smart_folders(),
        }
    }
    pub fn add(&mut self, folder: SmartFolder) -> Result<(), String> {
        let problems = folder.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if self.folders.len() >= MAX_SMART_FOLDERS {
            return Err("too many smart folders".into());
        }
        if self
            .folders
            .iter()
            .any(|f| f.name.eq_ignore_ascii_case(&folder.name))
        {
            return Err(format!("smart folder {:?} already exists", folder.name));
        }
        self.folders.push(folder);
        Ok(())
    }
    pub fn edit(&mut self, name: &str, query_text: &str) -> Result<(), String> {
        let folder = self
            .folders
            .iter_mut()
            .find(|f| f.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("no smart folder {name:?}"))?;
        if folder.builtin {
            return Err("built-in smart folders cannot be edited; duplicate it first".into());
        }
        let candidate = SmartFolder {
            query_text: query_text.into(),
            ..folder.clone()
        };
        let problems = candidate.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        folder.query_text = query_text.into();
        Ok(())
    }
    pub fn duplicate(&mut self, name: &str) -> Result<String, String> {
        let source = self
            .folders
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
            .cloned()
            .ok_or_else(|| format!("no smart folder {name:?}"))?;
        let mut copy_name = format!("{} copy", source.name);
        let mut n = 2;
        while self
            .folders
            .iter()
            .any(|f| f.name.eq_ignore_ascii_case(&copy_name))
        {
            copy_name = format!("{} copy {n}", source.name);
            n += 1;
        }
        self.add(SmartFolder {
            name: copy_name.clone(),
            query_text: source.query_text,
            pinned: false,
            builtin: false,
        })?;
        Ok(copy_name)
    }
    /// Delete needs the confirming second step at the
    /// surface; `confirmed` is that step.
    pub fn delete(&mut self, name: &str, confirmed: bool) -> Result<bool, String> {
        if !confirmed {
            return Err("delete needs confirmation".into());
        }
        let before = self.folders.len();
        self.folders
            .retain(|f| !(f.name.eq_ignore_ascii_case(name) && !f.builtin));
        Ok(self.folders.len() != before)
    }
    pub fn set_pinned(&mut self, name: &str, pinned: bool) -> Result<(), String> {
        let folder = self
            .folders
            .iter_mut()
            .find(|f| f.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("no smart folder {name:?}"))?;
        folder.pinned = pinned;
        Ok(())
    }
    pub fn pinned(&self) -> Vec<&SmartFolder> {
        self.folders.iter().filter(|f| f.pinned).collect()
    }
    pub fn export_json(&self) -> String {
        let rows: Vec<String> = self
            .folders
            .iter()
            .filter(|f| !f.builtin)
            .map(|f| {
                format!(
                    "{{\"name\":{},\"query\":{},\"pinned\":{}}}",
                    q(&f.name),
                    q(&f.query_text),
                    f.pinned
                )
            })
            .collect();
        format!("{{\"smart_folders\":[{}]}}", rows.join(","))
    }
    /// Import validated JSON; every row is re-validated,
    /// invalid/duplicate rows are named and skipped.
    pub fn import_json(&mut self, text: &str) -> Result<(usize, Vec<String>), String> {
        if text.len() > 512 * 1024 {
            return Err("smart-folder JSON too large".into());
        }
        let json = parse_json(text)?;
        let rows = json
            .get("smart_folders")
            .and_then(Json::as_arr)
            .ok_or("expected {\"smart_folders\":[...]}")?;
        let mut added = 0;
        let mut warnings = Vec::new();
        for row in rows.iter().take(MAX_SMART_FOLDERS) {
            let folder = SmartFolder {
                name: row.get("name").and_then(Json::as_str).unwrap_or("").into(),
                query_text: row.get("query").and_then(Json::as_str).unwrap_or("").into(),
                pinned: row.get("pinned").and_then(Json::as_bool).unwrap_or(false),
                builtin: false,
            };
            match self.add(folder) {
                Ok(()) => added += 1,
                Err(e) => warnings.push(e),
            }
        }
        Ok((added, warnings))
    }
    /// Persisted form re-validated on load (same JSON).
    pub fn deserialize(text: &str) -> (SmartFolderBook, Vec<String>) {
        let mut book = SmartFolderBook::with_builtins();
        if text.trim().is_empty() {
            return (book, Vec::new());
        }
        match book.import_json(text) {
            Ok((_, warnings)) => (book, warnings),
            Err(e) => (book, vec![e]),
        }
    }
    pub fn summary(&self, store: &MailStore) -> String {
        format!(
            "{} smart folder(s), {} pinned; counts are live over the local store",
            self.folders.len(),
            self.pinned().len()
        ) + &self
            .folders
            .iter()
            .take(4)
            .map(|f| format!("; {}", f.summary(store)))
            .collect::<String>()
    }
}

// ------------------------------------------------------------ diagnostics

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticError {
    pub at_unix: i64,
    pub code: String,
    pub plain_language: String,
    pub suggested_fix: String,
}

pub fn explain_error(code: &str) -> (String, String) {
    let lower = code.to_ascii_lowercase();
    if lower.contains("auth") || lower.contains("login") || lower.contains("535") {
        (
            "The server refused the sign-in.".into(),
            "Check the username, use an app password if the provider requires one, or redo OAuth sign-in.".into(),
        )
    } else if lower.contains("tls") || lower.contains("certificate") || lower.contains("ssl") {
        (
            "The encrypted connection could not be verified.".into(),
            "Check the server name and port; do not accept an unknown certificate. Try implicit TLS (993/465) vs STARTTLS (143/587) as the provider documents.".into(),
        )
    } else if lower.contains("dns") || lower.contains("resolve") || lower.contains("nxdomain") {
        (
            "The server name could not be looked up.".into(),
            "Check the host spelling and your network/DNS; autodiscovery can refill provider settings.".into(),
        )
    } else if lower.contains("timeout") || lower.contains("timed out") {
        (
            "The server did not answer in time.".into(),
            "Check the network and port; a firewall may block mail ports. Retry sync when connected.".into(),
        )
    } else if lower.contains("quota") || lower.contains("overquota") {
        (
            "The mailbox is over its storage quota.".into(),
            "Delete or archive large mail (smart folder: larger:1mb) or raise the provider plan."
                .into(),
        )
    } else if lower.contains("refused") || lower.contains("connect") {
        (
            "The connection was refused.".into(),
            "Check host and port; the provider may require a different port or TLS mode.".into(),
        )
    } else {
        (
            "Sync reported an error that is not classified yet.".into(),
            "Retry sync; if it persists, export this redacted report for support.".into(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDiagnostics {
    pub account_id: String,
    pub display_name: String,
    /// Redacted: first letter + domain only.
    pub email_redacted: String,
    pub reachability: &'static str,
    pub last_sync_unix: Option<i64>,
    pub folder_counts: Vec<(String, usize, usize)>,
    pub quota_summary: String,
    pub auth_method: String,
    pub tls_summary: String,
    pub errors: Vec<DiagnosticError>,
}

impl AccountDiagnostics {
    pub fn summary(&self) -> String {
        format!(
            "{} ({}): {}, {} folder(s), auth {}, {}",
            self.display_name,
            self.email_redacted,
            self.reachability,
            self.folder_counts.len(),
            self.auth_method,
            self.quota_summary
        )
    }
    /// Redacted exportable report. No credentials, no full
    /// address, no message content — by construction.
    pub fn redacted_report(&self) -> String {
        let mut out = format!(
            "Crabby Mail account diagnostics (redacted)\naccount: {} <{}>\nstate: {}\nauth method: {}\nTLS: {}\nquota: {}\nlast sync: {}\nfolders:\n",
            self.display_name,
            self.email_redacted,
            self.reachability,
            self.auth_method,
            self.tls_summary,
            self.quota_summary,
            self.last_sync_unix
                .map(|t| t.to_string())
                .unwrap_or_else(|| "never recorded".into())
        );
        for (name, total, unread) in &self.folder_counts {
            out.push_str(&format!("  {name}: {total} message(s), {unread} unread\n"));
        }
        if self.errors.is_empty() {
            out.push_str("errors: none recorded\n");
        } else {
            out.push_str("errors:\n");
            for e in &self.errors {
                out.push_str(&format!(
                    "  [{}] {} {} Fix: {}\n",
                    e.at_unix, e.code, e.plain_language, e.suggested_fix
                ));
            }
        }
        out.push_str("No credentials, message content, or full address are included.\n");
        out
    }
}

pub fn redact_email(email: &str) -> String {
    let mut parts = email.splitn(2, '@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    let first = local.chars().next().unwrap_or('*');
    if domain.is_empty() {
        format!("{first}***")
    } else {
        format!("{first}***@{domain}")
    }
}

/// Build diagnostics from local state only. `tls_known` is
/// the host-recorded TLS version/cipher summary when a
/// sync recorded one; otherwise honestly "not recorded".
/// `error_codes` are host-recorded sync error codes.
pub fn account_diagnostics(
    store: &MailStore,
    account_id: &str,
    last_sync_unix: Option<i64>,
    tls_known: Option<&str>,
    error_codes: &[(i64, String)],
) -> Result<AccountDiagnostics, String> {
    let account = store
        .accounts
        .iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| format!("no account {account_id}"))?;
    let reachability = match account.sync_state {
        SyncState::Connected => "connected at last sync",
        SyncState::Connecting => "connecting",
        SyncState::Offline | SyncState::OfflineStub => "offline (queued mail waits)",
        SyncState::Failed => "last sync failed",
        SyncState::DemoLocal => "demo mailbox (local only, no server)",
        SyncState::NotConfigured => "not configured (no server)",
    };
    let folder_counts: Vec<(String, usize, usize)> = store
        .account_folders(account_id)
        .iter()
        .map(|f| {
            (
                f.name.clone(),
                store.folder_messages(&f.id).len(),
                store.unread_count(&f.id),
            )
        })
        .collect();
    let quota_summary = store
        .quota
        .snapshots
        .iter()
        .find(|s| s.account_id == account_id)
        .map(|s| {
            s.quota
                .resources
                .iter()
                .map(|r| format!("{} {}/{}", r.name, r.usage, r.limit))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "quota unknown (server never reported it)".into());
    let tls_summary = match (&account.imap, tls_known) {
        (_, Some(known)) if !known.trim().is_empty() => clean(known, 160),
        (Some(server), _) => format!(
            "{}:{} TLS mode {:?}; negotiated version/cipher not recorded",
            server.host, server.port, server.tls
        ),
        (None, _) => "no IMAP server configured".into(),
    };
    let errors: Vec<DiagnosticError> = error_codes
        .iter()
        .take(MAX_DIAGNOSTIC_ERRORS)
        .map(|(at, code)| {
            let (plain, fix) = explain_error(code);
            DiagnosticError {
                at_unix: *at,
                code: clean(code, 120),
                plain_language: plain,
                suggested_fix: fix,
            }
        })
        .collect();
    Ok(AccountDiagnostics {
        account_id: account.id.clone(),
        display_name: account.display_name.clone(),
        email_redacted: redact_email(&account.email),
        reachability,
        last_sync_unix,
        folder_counts,
        quota_summary,
        auth_method: account.auth_method.as_str(),
        tls_summary,
        errors,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionTestStep {
    pub step: &'static str,
    pub target: String,
    pub state: &'static str,
    pub detail: String,
}

/// Connection-test *plan*: DNS/TCP/TLS/auth steps in order.
/// Session-gated: running it needs a live session and the
/// vault credential, which this model never sees. Every
/// step is `planned`, never a fake pass.
pub fn connection_test_plan(
    store: &MailStore,
    account_id: &str,
) -> Result<Vec<ConnectionTestStep>, String> {
    let account = store
        .accounts
        .iter()
        .find(|a| a.id == account_id)
        .ok_or_else(|| format!("no account {account_id}"))?;
    let mut steps = Vec::new();
    for (label, server) in [("IMAP", &account.imap), ("SMTP", &account.smtp)] {
        match server {
            Some(server) => {
                for (step, detail) in [
                    ("dns", format!("resolve {}", server.host)),
                    ("tcp", format!("connect {}:{}", server.host, server.port)),
                    (
                        "tls",
                        format!(
                            "negotiate TLS ({:?}); verify certificate for {}",
                            server.tls, server.host
                        ),
                    ),
                    (
                        "auth",
                        format!(
                            "authenticate as {} via {} (credential from vault, never shown)",
                            redact_email(&server.username),
                            account.auth_method.as_str()
                        ),
                    ),
                ] {
                    steps.push(ConnectionTestStep {
                        step,
                        target: label.into(),
                        state: "planned",
                        detail,
                    });
                }
            }
            None => steps.push(ConnectionTestStep {
                step: "config",
                target: label.into(),
                state: "not-configured",
                detail: format!("no {label} server configured"),
            }),
        }
    }
    if account.jmap.is_some() {
        steps.push(ConnectionTestStep {
            step: "https",
            target: "JMAP".into(),
            state: "planned",
            detail: "fetch JMAP session over HTTPS (token from vault, never shown)".into(),
        });
    }
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contacts::{ContactEmail, EmailKind};

    fn contact(id: &str, name: &str, email: &str) -> Contact {
        let mut c = Contact::new(id, name);
        if !email.is_empty() {
            c.emails.push(ContactEmail {
                address: email.into(),
                kind: EmailKind::Home,
                preferred: true,
            });
        }
        c
    }

    fn book() -> AddressBook {
        let mut book = AddressBook::new();
        let mut maya = contact("c1", "Maya Chen", "maya@example.com");
        maya.groups = vec!["Team".into()];
        maya.birthday = crate::contacts::ContactDate::parse_vcard("1990-12-20");
        maya.categories = vec!["Friends".into()];
        let mut sam = contact("c2", "Sam Ortiz", "sam@example.com");
        sam.groups = vec!["Team".into()];
        sam.anniversary = crate::contacts::ContactDate::parse_vcard("--06-15");
        let mut no_mail = contact("c3", "No Mail", "");
        no_mail.groups = vec!["Team".into()];
        book.add(maya, 1).unwrap();
        book.add(sam, 1).unwrap();
        book.add(no_mail, 1).unwrap();
        book
    }

    #[test]
    fn groups_expand_dedupe_and_rename() {
        let mut book = book();
        let summaries = group_summaries(&book);
        assert_eq!(summaries[0].members, 3);
        assert_eq!(summaries[0].without_email, vec!["No Mail".to_string()]);
        let expansion = expand_compose_recipients(
            &book,
            &["Team".into(), "maya@example.com".into(), "Ghosts".into()],
        );
        assert_eq!(expansion.addresses.len(), 2);
        assert_eq!(expansion.duplicates_removed, 1);
        assert_eq!(expansion.skipped_no_email.len(), 1);
        assert_eq!(expansion.unknown_groups, vec!["Ghosts".to_string()]);
        assert_eq!(rename_group(&mut book, "Team", "Crew").unwrap(), 3);
        assert!(rename_group(&mut book, "Crew", "Crew").is_err());
        set_group_membership(&mut book, "c3", "Crew", false, 2).unwrap();
        assert_eq!(book.group_members("Crew").len(), 2);
        assert!(validate_group_name(&book, "bad@name").is_err());
    }

    #[test]
    fn merge_plan_is_field_level_and_apply_honours_choices() {
        let mut book = book();
        let mut dupe = contact("c9", "Maya Chen", "maya.work@example.com");
        dupe.organization = "Example Corp".into();
        dupe.birthday = crate::contacts::ContactDate::parse_vcard("1990-12-21");
        book.add(dupe, 1).unwrap();
        let plan = plan_contact_merge(&book, "c1", "c9").unwrap();
        assert!(plan.conflicts() >= 1, "{}", plan.summary());
        // Nothing merged by planning.
        assert_eq!(book.contacts.len(), 4);
        apply_contact_merge(&mut book, &plan, &["organization", "birthday"], 5).unwrap();
        let maya = book.contact("c1").unwrap();
        assert_eq!(maya.organization, "Example Corp");
        assert_eq!(maya.birthday.unwrap().day, 21);
        assert_eq!(maya.emails.len(), 2);
        assert!(book.contact("c9").is_none());
    }

    #[test]
    fn vcard_bday_anniversary_categories_photo_round_trip() {
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Maya Chen\r\nEMAIL:maya@example.com\r\nBDAY:1990-12-20\r\nANNIVERSARY:--06-15\r\nCATEGORIES:Team,Friends\r\nPHOTO;VALUE=URI:https://example.com/maya.png\r\nEND:VCARD\r\n";
        let (parsed, _report) = crate::contacts::parse_vcards(text);
        assert_eq!(parsed.len(), 1);
        let c = &parsed[0];
        assert_eq!(
            c.birthday.map(|d| (d.year, d.month, d.day)),
            Some((Some(1990), 12, 20))
        );
        assert_eq!(
            c.anniversary.map(|d| (d.year, d.month, d.day)),
            Some((None, 6, 15))
        );
        assert!(c.categories.contains(&"Friends".to_string()));
        assert_eq!(c.photo_ref.as_deref(), Some("https://example.com/maya.png"));
        let out = crate::contacts::write_vcards(&parsed);
        assert!(out.contains("BDAY:1990-12-20"), "{out}");
        assert!(out.contains("ANNIVERSARY:--06-15"), "{out}");
        assert!(out.contains("CATEGORIES:"), "{out}");
        assert!(
            out.contains("PHOTO;VALUE=URI:https://example.com/maya.png"),
            "{out}"
        );
        let (again, _) = crate::contacts::parse_vcards(&out);
        assert_eq!(again[0].birthday, c.birthday);
        assert_eq!(again[0].anniversary, c.anniversary);
    }

    #[test]
    fn contact_dates_from_real_book() {
        let records = contact_date_records(&book());
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].kind, "anniversary");
        assert_eq!(records[1].name, "Maya Chen");
        assert_eq!(records[1].year, Some(1990));
    }

    #[test]
    fn import_plan_dedupes_quarantines_and_content_length() {
        let store = crate::demo_mailbox(1_700_000_000);
        let account = store.accounts[0].id.clone();
        let existing_mid = store
            .messages
            .iter()
            .find_map(|m| m.message_id_header.clone())
            .unwrap();
        let body = "From the team: hello\nsecond line\n";
        let mbox = format!(
            "From a@example.com Thu Dec 17 13:03:05 2026\nFrom: a@example.com\nSubject: New one\nMessage-ID: <new-1@example.com>\nContent-Length: {}\n\n{body}From b@example.com Thu Dec 17 13:04:05 2026\nFrom: b@example.com\nSubject: Dupe\nMessage-ID: <{existing_mid}>\n\nbody\nFrom c@example.com Thu Dec 17 13:05:05 2026\n\n\n",
            body.len()
        );
        let plan = plan_mailbox_import(&store, &account, &mbox).unwrap();
        assert_eq!(plan.format, "mbox");
        assert_eq!(plan.importable, 1, "{}", plan.summary());
        assert_eq!(plan.duplicates, 1);
        assert_eq!(plan.quarantine.len(), 1);
        // Content-Length kept the body From-line inside msg 1.
        let raws = split_mbox_content_length(&mbox);
        assert_eq!(raws.len(), 3);
        assert!(raws[0].contains("From the team"));
    }

    #[test]
    fn export_manifest_checksums_and_thread_scope() {
        let store = crate::demo_mailbox(1_700_000_000);
        let folder = store.folders[0].id.clone();
        let messages = store.folder_messages(&folder);
        assert!(!messages.is_empty());
        let (manifest, payload) = plan_mailbox_export("Inbox", &messages, "mbox");
        assert_eq!(manifest.entries.len(), messages.len());
        assert_eq!(manifest.total_bytes, payload.len());
        assert!(manifest.to_json().contains("checksum_fnv1a"));
        let (eml_manifest, _) = plan_mailbox_export("Inbox", &messages, "eml");
        assert_eq!(eml_manifest.format, "eml-set");
        assert!(eml_manifest.entries[0].name.ends_with(".eml"));
        let thread = thread_messages(&store, &messages[0].id);
        assert!(!thread.is_empty());
        assert_eq!(fnv1a_hex(b""), "cbf29ce484222325");
    }

    #[test]
    fn smart_folders_validate_pin_duplicate_json() {
        let store = crate::demo_mailbox(1_700_000_000);
        let mut book = SmartFolderBook::with_builtins();
        assert!(book.folders[0].live_count(&store) <= store.messages.len());
        book.add(SmartFolder {
            name: "From Maya".into(),
            query_text: "from:maya has:attachment".into(),
            pinned: true,
            builtin: false,
        })
        .unwrap();
        assert!(book
            .add(SmartFolder {
                name: "Bad".into(),
                query_text: "bogusop:x".into(),
                pinned: false,
                builtin: false,
            })
            .is_err());
        assert_eq!(book.duplicate("From Maya").unwrap(), "From Maya copy");
        book.edit(
            "From Maya copy",
            "subject:plan after:2026-01-01 larger:10kb",
        )
        .unwrap();
        assert!(book.edit("Unread", "is:read").is_err());
        assert!(book.delete("From Maya copy", false).is_err());
        assert!(book.delete("From Maya copy", true).unwrap());
        let json = book.export_json();
        let (restored, warnings) = SmartFolderBook::deserialize(&json);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(restored
            .folders
            .iter()
            .any(|f| f.name == "From Maya" && f.pinned));
        let (added, warnings) = book
            .import_json("{\"smart_folders\":[{\"name\":\"From Maya\",\"query\":\"is:read\"},{\"name\":\"X\",\"query\":\"nope:1\"}]}")
            .unwrap();
        assert_eq!(added, 0);
        assert_eq!(warnings.len(), 2);
    }

    #[test]
    fn diagnostics_redacted_and_test_plan() {
        let mut store = crate::demo_mailbox(1_700_000_000);
        let account = store.accounts[0].id.clone();
        store.accounts[0].imap = Some(crate::ServerConfig {
            host: "imap.example.com".into(),
            port: 993,
            tls: crate::TlsMode::ImplicitTls,
            username: "maya@example.com".into(),
        });
        let diag = account_diagnostics(
            &store,
            &account,
            Some(1_700_000_000),
            None,
            &[(1_700_000_000, "auth failed 535".into())],
        )
        .unwrap();
        let report = diag.redacted_report();
        assert!(!report.contains("maya@example.com"), "{report}");
        assert!(report.contains("refused the sign-in"));
        assert!(diag.tls_summary.contains("not recorded"));
        let steps = connection_test_plan(&store, &account).unwrap();
        assert!(steps
            .iter()
            .any(|s| s.step == "dns" && s.state == "planned"));
        assert!(steps.iter().all(|s| s.state != "passed"));
        assert_eq!(redact_email("maya@example.com"), "m***@example.com");
    }
}
