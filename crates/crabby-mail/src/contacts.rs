//! Address book: contacts, groups, vCard interchange, and
//! recipient autocomplete.
//!
//! Until now Crabby Mail had no contact model at all: compose
//! took typed addresses, and the people a user mails most were
//! retyped (and mistyped) every time. This module is the local
//! address book — a bounded contact store with groups, RFC 6350
//! (vCard 4.0) / RFC 2426 (vCard 3.0) import and export, CSV
//! import/export for spreadsheet round-trips, duplicate
//! detection and merge, history-derived suggestions from the
//! local message store, and ranked autocomplete for the compose
//! recipient fields.
//!
//! Honest limits: everything is local. Nothing is synced to a
//! CardDAV/Google/iCloud service, no address is verified against
//! a server, and suggestions are derived only from mail already
//! in the local store (never uploaded anywhere). vCard photos
//! and other binary properties are preserved verbatim as extra
//! lines on round-trip but are not decoded or displayed. There
//! is no GUI surface yet; the host paints [`AddressBook`] and
//! [`autocomplete`] results.

use crate::{Address, Message};
use std::collections::BTreeMap;

/// Most contacts one address book holds.
pub const MAX_CONTACTS: usize = 20_000;
/// Most groups one address book holds.
pub const MAX_GROUPS: usize = 512;
/// Most e-mail addresses on one contact.
pub const MAX_EMAILS_PER_CONTACT: usize = 16;
/// Most phone numbers on one contact.
pub const MAX_PHONES_PER_CONTACT: usize = 16;
/// Longest single text field kept (chars).
pub const MAX_FIELD_CHARS: usize = 1_000;
/// Longest notes field kept (chars).
pub const MAX_NOTES_CHARS: usize = 8_000;
/// Largest vCard/CSV import accepted in one call (bytes).
pub const MAX_IMPORT_BYTES: usize = 32 * 1024 * 1024;
/// Most autocomplete rows returned.
pub const MAX_AUTOCOMPLETE: usize = 50;
/// Most history suggestions returned.
pub const MAX_SUGGESTIONS: usize = 200;

fn clamp(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

/// Canonical form for matching: trimmed, lower-cased. The
/// display form on the contact is never rewritten by matching.
pub fn normalize_email(email: &str) -> String {
    email
        .trim()
        .trim_matches(|c| c == '<' || c == '>')
        .to_ascii_lowercase()
}

/// Conservative address shape check for contact entry: one `@`,
/// non-empty local part without spaces/controls, dotted domain
/// with a non-empty final label. This is a typo guard for a
/// local address book, not full RFC 5322 validation and never a
/// deliverability claim.
pub fn plausible_email(email: &str) -> bool {
    let e = normalize_email(email);
    // Quoted-string local parts and domain literals are real
    // mailboxes (see `mailbox`); the shape check below stays
    // as the typo guard for everything else.
    if crate::mailbox::is_valid_mailbox(&e) {
        return true;
    }
    if e.is_empty() || e.len() > 254 || e.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let mut parts = e.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".!#$%&'*+-/=?^_`{|}~".contains(c))
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && labels.last().is_some_and(|l| l.len() >= 2)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EmailKind {
    #[default]
    Home,
    Work,
    Other,
}

impl EmailKind {
    pub fn label(self) -> &'static str {
        match self {
            EmailKind::Home => "home",
            EmailKind::Work => "work",
            EmailKind::Other => "other",
        }
    }
    fn from_type(value: &str) -> EmailKind {
        let v = value.to_ascii_lowercase();
        if v.contains("work") {
            EmailKind::Work
        } else if v.contains("home") || v.contains("internet") || v.contains("pref") {
            EmailKind::Home
        } else {
            EmailKind::Other
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactEmail {
    pub address: String,
    pub kind: EmailKind,
    pub preferred: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactPhone {
    pub number: String,
    pub kind: EmailKind,
}

/// A month/day date with optional year (vCard BDAY /
/// ANNIVERSARY). Yearless dates (`--MM-DD`) are first-class:
/// many address books know the day but not the year.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContactDate {
    pub year: Option<i32>,
    pub month: u32,
    pub day: u32,
}

impl ContactDate {
    pub fn new(year: Option<i32>, month: u32, day: u32) -> Option<ContactDate> {
        let max_day = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => 29,
            _ => return None,
        };
        if day == 0 || day > max_day {
            return None;
        }
        if let Some(y) = year {
            if !(1850..=2200).contains(&y) {
                return None;
            }
            // Feb 29 needs a leap year when the year is known.
            if month == 2 && day == 29 && !(y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) {
                return None;
            }
        }
        Some(ContactDate { year, month, day })
    }
    /// vCard value: `YYYYMMDD`, `YYYY-MM-DD`, or `--MM-DD`.
    pub fn parse_vcard(value: &str) -> Option<ContactDate> {
        let v = value.trim().split('T').next().unwrap_or("").trim();
        if let Some(rest) = v.strip_prefix("--") {
            let rest = rest.replace('-', "");
            if rest.len() != 4 {
                return None;
            }
            return ContactDate::new(None, rest[..2].parse().ok()?, rest[2..].parse().ok()?);
        }
        let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() == 8 && v.chars().all(|c| c.is_ascii_digit() || c == '-') {
            return ContactDate::new(
                Some(digits[..4].parse().ok()?),
                digits[4..6].parse().ok()?,
                digits[6..8].parse().ok()?,
            );
        }
        if digits.len() == 4 {
            return ContactDate::new(None, digits[..2].parse().ok()?, digits[2..].parse().ok()?);
        }
        None
    }
    pub fn to_vcard(self) -> String {
        match self.year {
            Some(y) => format!("{y:04}-{:02}-{:02}", self.month, self.day),
            None => format!("--{:02}-{:02}", self.month, self.day),
        }
    }
    pub fn label(self) -> String {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let m = MONTHS
            .get((self.month.saturating_sub(1)) as usize)
            .copied()
            .unwrap_or("?");
        match self.year {
            Some(y) => format!("{m} {}, {y}", self.day),
            None => format!("{m} {}", self.day),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Contact {
    /// Stable local id (`c1`, `c2`, ... or the vCard `UID`).
    pub id: String,
    pub display_name: String,
    pub given_name: String,
    pub family_name: String,
    pub emails: Vec<ContactEmail>,
    pub phones: Vec<ContactPhone>,
    pub organization: String,
    pub title: String,
    pub notes: String,
    /// Group names this contact belongs to.
    pub groups: Vec<String>,
    pub favorite: bool,
    /// vCard BDAY (Leap-32).
    pub birthday: Option<ContactDate>,
    /// vCard ANNIVERSARY (Leap-32).
    pub anniversary: Option<ContactDate>,
    /// vCard CATEGORIES distinct from group membership
    /// (groups also export as CATEGORIES for compat; the
    /// union is written, categories parse back here and
    /// group names stay groups — see leap32 docs).
    pub categories: Vec<String>,
    /// PHOTO reference (URI or `data:` prefix summary) —
    /// binary photo data is never decoded here; the raw
    /// line is also preserved in extra_vcard_lines when
    /// it is not a plain URI.
    pub photo_ref: Option<String>,
    /// Unix seconds; 0 = unknown.
    pub created_unix: i64,
    pub updated_unix: i64,
    /// vCard lines we do not model (PHOTO, ADR, X-*, ...),
    /// preserved verbatim so export does not silently drop them.
    pub extra_vcard_lines: Vec<String>,
}

impl Contact {
    pub fn new(id: impl Into<String>, display_name: impl Into<String>) -> Contact {
        Contact {
            id: id.into(),
            display_name: clamp(&display_name.into(), MAX_FIELD_CHARS),
            ..Contact::default()
        }
    }

    /// Name to show: display name, else given+family, else the
    /// preferred e-mail, else the id.
    pub fn label(&self) -> String {
        if !self.display_name.trim().is_empty() {
            return self.display_name.clone();
        }
        let joined = format!("{} {}", self.given_name, self.family_name);
        let joined = joined.trim();
        if !joined.is_empty() {
            return joined.to_string();
        }
        self.preferred_email()
            .map(|e| e.address.clone())
            .unwrap_or_else(|| self.id.clone())
    }

    pub fn preferred_email(&self) -> Option<&ContactEmail> {
        self.emails
            .iter()
            .find(|e| e.preferred)
            .or_else(|| self.emails.first())
    }

    pub fn has_email(&self, email: &str) -> bool {
        let want = normalize_email(email);
        self.emails
            .iter()
            .any(|e| normalize_email(&e.address) == want)
    }

    /// Structural problems, empty when usable. A contact needs a
    /// name or an e-mail; every e-mail must be plausible.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.id.trim().is_empty() {
            problems.push("contact has no id".into());
        }
        if self.display_name.trim().is_empty()
            && self.given_name.trim().is_empty()
            && self.family_name.trim().is_empty()
            && self.emails.is_empty()
        {
            problems.push("contact has neither a name nor an e-mail address".into());
        }
        if self.emails.len() > MAX_EMAILS_PER_CONTACT {
            problems.push(format!(
                "more than {MAX_EMAILS_PER_CONTACT} e-mail addresses"
            ));
        }
        if let Some(photo) = &self.photo_ref {
            let lower = photo.to_ascii_lowercase();
            if !(lower.starts_with("https://")
                || lower.starts_with("http://")
                || lower.starts_with("data:image/"))
            {
                problems.push("photo reference must be an http(s) URI or data:image".into());
            }
        }
        for e in &self.emails {
            if !plausible_email(&e.address) {
                problems.push(format!("implausible e-mail address: {}", e.address));
            }
        }
        problems
    }

    fn sanitize(&mut self) {
        self.display_name = clamp(&self.display_name, MAX_FIELD_CHARS);
        self.given_name = clamp(&self.given_name, MAX_FIELD_CHARS);
        self.family_name = clamp(&self.family_name, MAX_FIELD_CHARS);
        self.organization = clamp(&self.organization, MAX_FIELD_CHARS);
        self.title = clamp(&self.title, MAX_FIELD_CHARS);
        self.notes = clamp(&self.notes, MAX_NOTES_CHARS);
        self.emails.truncate(MAX_EMAILS_PER_CONTACT);
        self.phones.truncate(MAX_PHONES_PER_CONTACT);
        // One preferred address: the first flagged wins.
        let mut seen_preferred = false;
        for e in &mut self.emails {
            e.address = e.address.trim().to_string();
            if e.preferred && seen_preferred {
                e.preferred = false;
            }
            seen_preferred |= e.preferred;
        }
        self.groups.retain(|g| !g.trim().is_empty());
        self.groups.sort();
        self.groups.dedup();
        self.categories = self
            .categories
            .iter()
            .map(|c| clamp(c, MAX_FIELD_CHARS))
            .filter(|c| !c.is_empty())
            .collect();
        self.categories.sort();
        self.categories.dedup();
        self.categories.truncate(64);
        if let Some(photo) = &self.photo_ref {
            let photo = clamp(photo, MAX_FIELD_CHARS);
            self.photo_ref = if photo.is_empty() { None } else { Some(photo) };
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactGroup {
    pub name: String,
    pub member_ids: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressBook {
    pub contacts: Vec<Contact>,
    pub groups: Vec<ContactGroup>,
    next_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContactError {
    Full,
    DuplicateEmail { existing_id: String, email: String },
    Invalid(Vec<String>),
    NotFound(String),
}

impl std::fmt::Display for ContactError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContactError::Full => write!(f, "address book is full ({MAX_CONTACTS} contacts)"),
            ContactError::DuplicateEmail { existing_id, email } => {
                write!(f, "{email} already belongs to contact {existing_id}")
            }
            ContactError::Invalid(p) => write!(f, "invalid contact: {}", p.join("; ")),
            ContactError::NotFound(id) => write!(f, "no contact {id}"),
        }
    }
}

impl AddressBook {
    pub fn new() -> AddressBook {
        AddressBook::default()
    }

    fn fresh_id(&mut self) -> String {
        loop {
            self.next_id += 1;
            let id = format!("c{}", self.next_id);
            if !self.contacts.iter().any(|c| c.id == id) {
                return id;
            }
        }
    }

    pub fn contact(&self, id: &str) -> Option<&Contact> {
        self.contacts.iter().find(|c| c.id == id)
    }

    pub fn by_email(&self, email: &str) -> Option<&Contact> {
        self.contacts.iter().find(|c| c.has_email(email))
    }

    /// Add a contact. An empty id is assigned. Adding an e-mail
    /// that already belongs to another contact is refused (the
    /// caller merges or edits instead) so one address never
    /// silently lives on two people.
    pub fn add(&mut self, mut contact: Contact, now_unix: i64) -> Result<String, ContactError> {
        if self.contacts.len() >= MAX_CONTACTS {
            return Err(ContactError::Full);
        }
        if contact.id.trim().is_empty() {
            contact.id = self.fresh_id();
        }
        contact.sanitize();
        let problems = contact.validate();
        if !problems.is_empty() {
            return Err(ContactError::Invalid(problems));
        }
        for e in &contact.emails {
            if let Some(existing) = self.by_email(&e.address) {
                return Err(ContactError::DuplicateEmail {
                    existing_id: existing.id.clone(),
                    email: e.address.clone(),
                });
            }
        }
        if contact.created_unix == 0 {
            contact.created_unix = now_unix;
        }
        contact.updated_unix = now_unix;
        let id = contact.id.clone();
        self.contacts.push(contact);
        self.sync_group_membership();
        Ok(id)
    }

    pub fn update(&mut self, mut contact: Contact, now_unix: i64) -> Result<(), ContactError> {
        let idx = self
            .contacts
            .iter()
            .position(|c| c.id == contact.id)
            .ok_or_else(|| ContactError::NotFound(contact.id.clone()))?;
        contact.sanitize();
        let problems = contact.validate();
        if !problems.is_empty() {
            return Err(ContactError::Invalid(problems));
        }
        for e in &contact.emails {
            if let Some(existing) = self.by_email(&e.address) {
                if existing.id != contact.id {
                    return Err(ContactError::DuplicateEmail {
                        existing_id: existing.id.clone(),
                        email: e.address.clone(),
                    });
                }
            }
        }
        contact.created_unix = self.contacts[idx].created_unix;
        contact.updated_unix = now_unix;
        self.contacts[idx] = contact;
        self.sync_group_membership();
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.contacts.len();
        self.contacts.retain(|c| c.id != id);
        if self.contacts.len() != before {
            self.sync_group_membership();
            true
        } else {
            false
        }
    }

    /// Rebuild group member lists from the contacts' own group
    /// names (single source of truth), dropping empty groups
    /// beyond the cap in name order.
    fn sync_group_membership(&mut self) {
        let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for c in &self.contacts {
            for g in &c.groups {
                by_name.entry(g.clone()).or_default().push(c.id.clone());
            }
        }
        self.groups = by_name
            .into_iter()
            .take(MAX_GROUPS)
            .map(|(name, member_ids)| ContactGroup { name, member_ids })
            .collect();
    }

    pub fn group_members<'a>(&'a self, name: &str) -> Vec<&'a Contact> {
        self.contacts
            .iter()
            .filter(|c| c.groups.iter().any(|g| g.eq_ignore_ascii_case(name)))
            .collect()
    }

    /// All preferred addresses of a group, for expanding a group
    /// name typed into a recipient field. Members without an
    /// e-mail are skipped and named in the second return value —
    /// never silently dropped.
    pub fn expand_group(&self, name: &str) -> (Vec<Address>, Vec<String>) {
        let mut addresses = Vec::new();
        let mut skipped = Vec::new();
        for c in self.group_members(name) {
            match c.preferred_email() {
                Some(e) => addresses.push(Address::new(Some(&c.label()), &e.address)),
                None => skipped.push(c.label()),
            }
        }
        (addresses, skipped)
    }

    /// Case-insensitive substring search over name, e-mails,
    /// organization, and groups. Favorites first, then label.
    pub fn search(&self, query: &str) -> Vec<&Contact> {
        let q = query.trim().to_ascii_lowercase();
        let mut hits: Vec<&Contact> = self
            .contacts
            .iter()
            .filter(|c| {
                q.is_empty()
                    || c.label().to_ascii_lowercase().contains(&q)
                    || c.organization.to_ascii_lowercase().contains(&q)
                    || c.emails
                        .iter()
                        .any(|e| e.address.to_ascii_lowercase().contains(&q))
                    || c.groups.iter().any(|g| g.to_ascii_lowercase().contains(&q))
            })
            .collect();
        hits.sort_by(|a, b| {
            b.favorite.cmp(&a.favorite).then_with(|| {
                a.label()
                    .to_ascii_lowercase()
                    .cmp(&b.label().to_ascii_lowercase())
            })
        });
        hits
    }

    /// Pairs that look like the same person: shared e-mail
    /// (possible after import bypass) or identical normalized
    /// name plus a shared e-mail domain. Report only — merging
    /// is always the user's explicit call.
    pub fn duplicate_candidates(&self) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for (i, a) in self.contacts.iter().enumerate() {
            for b in &self.contacts[i + 1..] {
                let shared = a
                    .emails
                    .iter()
                    .find(|e| b.has_email(&e.address))
                    .map(|e| e.address.clone());
                if let Some(email) = shared {
                    out.push((a.id.clone(), b.id.clone(), format!("shared e-mail {email}")));
                    continue;
                }
                let same_name = !a.label().is_empty()
                    && a.label().eq_ignore_ascii_case(&b.label())
                    && a.label().contains(' ');
                let shared_domain = a.emails.iter().any(|ea| {
                    b.emails.iter().any(|eb| {
                        domain_of(&ea.address) == domain_of(&eb.address)
                            && !domain_of(&ea.address).is_empty()
                    })
                });
                if same_name && shared_domain {
                    out.push((
                        a.id.clone(),
                        b.id.clone(),
                        "same name and e-mail domain".into(),
                    ));
                }
            }
        }
        out
    }

    /// Merge `other_id` into `keep_id`: union of e-mails/phones/
    /// groups, first non-empty scalar fields win, notes joined,
    /// favorite if either was. The merged-away contact is
    /// removed. Explicit user action only.
    pub fn merge(
        &mut self,
        keep_id: &str,
        other_id: &str,
        now_unix: i64,
    ) -> Result<(), ContactError> {
        if keep_id == other_id {
            return Err(ContactError::Invalid(vec![
                "cannot merge a contact into itself".into(),
            ]));
        }
        let other = self
            .contact(other_id)
            .cloned()
            .ok_or_else(|| ContactError::NotFound(other_id.into()))?;
        let keep = self
            .contacts
            .iter_mut()
            .find(|c| c.id == keep_id)
            .ok_or_else(|| ContactError::NotFound(keep_id.into()))?;
        for e in other.emails {
            if !keep.has_email(&e.address) && keep.emails.len() < MAX_EMAILS_PER_CONTACT {
                keep.emails.push(e);
            }
        }
        for p in other.phones {
            if !keep.phones.iter().any(|x| x.number == p.number)
                && keep.phones.len() < MAX_PHONES_PER_CONTACT
            {
                keep.phones.push(p);
            }
        }
        for g in other.groups {
            if !keep.groups.contains(&g) {
                keep.groups.push(g);
            }
        }
        if keep.display_name.is_empty() {
            keep.display_name = other.display_name;
        }
        if keep.organization.is_empty() {
            keep.organization = other.organization;
        }
        if keep.title.is_empty() {
            keep.title = other.title;
        }
        if !other.notes.is_empty() && !keep.notes.contains(&other.notes) {
            if !keep.notes.is_empty() {
                keep.notes.push_str("\n---\n");
            }
            keep.notes.push_str(&other.notes);
        }
        keep.favorite |= other.favorite;
        if keep.birthday.is_none() {
            keep.birthday = other.birthday;
        }
        if keep.anniversary.is_none() {
            keep.anniversary = other.anniversary;
        }
        for cat in other.categories {
            if !keep.categories.contains(&cat) {
                keep.categories.push(cat);
            }
        }
        if keep.photo_ref.is_none() {
            keep.photo_ref = other.photo_ref;
        }
        keep.extra_vcard_lines.extend(other.extra_vcard_lines);
        keep.sanitize();
        keep.updated_unix = now_unix;
        self.contacts.retain(|c| c.id != other_id);
        self.sync_group_membership();
        Ok(())
    }
}

fn domain_of(email: &str) -> String {
    normalize_email(email)
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_string()
}

// ---------------- autocomplete & history suggestions ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocompleteHit {
    pub contact_id: Option<String>,
    pub name: String,
    pub email: String,
    /// Higher is better; exposed so the host can explain order.
    pub score: i64,
    pub group: Option<String>,
}

/// Ranked recipient completion for a typed prefix. Matches
/// contact name words, e-mail local part/domain, and group
/// names; favorites and frequently-mailed addresses (from
/// `history_counts`, normalized e-mail -> count) rank higher.
/// Group hits carry `group: Some(name)` and an empty e-mail —
/// expanding them is [`AddressBook::expand_group`].
pub fn autocomplete(
    book: &AddressBook,
    prefix: &str,
    history_counts: &BTreeMap<String, u32>,
    limit: usize,
) -> Vec<AutocompleteHit> {
    let q = prefix.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<AutocompleteHit> = Vec::new();
    for c in &book.contacts {
        let label = c.label();
        let label_l = label.to_ascii_lowercase();
        for e in &c.emails {
            let addr_l = e.address.to_ascii_lowercase();
            let local = addr_l.split('@').next().unwrap_or("");
            let mut score: Option<i64> = None;
            if addr_l.starts_with(&q) || local.starts_with(&q) {
                score = Some(100);
            } else if label_l.starts_with(&q)
                || label_l.split_whitespace().any(|w| w.starts_with(&q))
            {
                score = Some(90);
            } else if addr_l.contains(&q) || label_l.contains(&q) {
                score = Some(50);
            }
            if let Some(mut s) = score {
                if e.preferred {
                    s += 5;
                }
                if c.favorite {
                    s += 10;
                }
                s += i64::from(
                    history_counts
                        .get(&normalize_email(&e.address))
                        .copied()
                        .unwrap_or(0)
                        .min(50),
                );
                hits.push(AutocompleteHit {
                    contact_id: Some(c.id.clone()),
                    name: label.clone(),
                    email: e.address.clone(),
                    score: s,
                    group: None,
                });
            }
        }
    }
    for g in &book.groups {
        if g.name.to_ascii_lowercase().starts_with(&q) {
            hits.push(AutocompleteHit {
                contact_id: None,
                name: format!("{} ({} people)", g.name, g.member_ids.len()),
                email: String::new(),
                score: 95,
                group: Some(g.name.clone()),
            });
        }
    }
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.email.cmp(&b.email))
    });
    hits.truncate(limit.clamp(1, MAX_AUTOCOMPLETE));
    hits
}

/// Count how often each address appears in local mail (from/to/
/// cc), excluding the user's own addresses. Feeds
/// [`autocomplete`] ranking; computed locally, never uploaded.
pub fn history_counts(messages: &[Message], own_addresses: &[&str]) -> BTreeMap<String, u32> {
    let own: Vec<String> = own_addresses.iter().map(|a| normalize_email(a)).collect();
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for m in messages {
        let mut seen: Vec<String> = Vec::new();
        for addr in std::iter::once(&m.from)
            .chain(m.to.iter())
            .chain(m.cc.iter())
        {
            let key = normalize_email(&addr.email);
            if key.is_empty() || own.contains(&key) || seen.contains(&key) {
                continue;
            }
            seen.push(key.clone());
            *counts.entry(key).or_insert(0) += 1;
        }
    }
    counts
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactSuggestion {
    pub name: String,
    pub email: String,
    pub message_count: u32,
    pub last_seen_unix: i64,
}

/// People in local mail who are not in the address book yet,
/// most-mailed first. Suggestion only — adding stays explicit.
pub fn suggest_contacts(
    book: &AddressBook,
    messages: &[Message],
    own_addresses: &[&str],
) -> Vec<ContactSuggestion> {
    let own: Vec<String> = own_addresses.iter().map(|a| normalize_email(a)).collect();
    let mut by_email: BTreeMap<String, ContactSuggestion> = BTreeMap::new();
    for m in messages {
        for addr in std::iter::once(&m.from)
            .chain(m.to.iter())
            .chain(m.cc.iter())
        {
            let key = normalize_email(&addr.email);
            if key.is_empty()
                || own.contains(&key)
                || !plausible_email(&key)
                || book.by_email(&key).is_some()
            {
                continue;
            }
            let entry = by_email.entry(key.clone()).or_insert(ContactSuggestion {
                name: String::new(),
                email: addr.email.clone(),
                message_count: 0,
                last_seen_unix: 0,
            });
            entry.message_count += 1;
            entry.last_seen_unix = entry.last_seen_unix.max(m.date_unix);
            if entry.name.is_empty() {
                if let Some(name) = &addr.name {
                    if !name.trim().is_empty() && !name.contains('@') {
                        entry.name = clamp(name, MAX_FIELD_CHARS);
                    }
                }
            }
        }
    }
    let mut out: Vec<ContactSuggestion> = by_email.into_values().collect();
    out.sort_by(|a, b| {
        b.message_count
            .cmp(&a.message_count)
            .then_with(|| b.last_seen_unix.cmp(&a.last_seen_unix))
            .then_with(|| a.email.cmp(&b.email))
    });
    out.truncate(MAX_SUGGESTIONS);
    out
}

// ---------------- vCard ----------------

fn vcard_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace(',', "\\,")
        .replace(';', "\\;")
}

fn vcard_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn fold_vcard_line(line: &str, out: &mut String) {
    // RFC 6350 folding at 75 octets, UTF-8 boundary safe.
    let mut rest = line;
    let mut first = true;
    loop {
        let budget = if first { 75 } else { 74 };
        if rest.len() <= budget {
            if !first {
                out.push(' ');
            }
            out.push_str(rest);
            out.push_str("\r\n");
            return;
        }
        let mut cut = budget;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(&rest[..cut]);
        out.push_str("\r\n");
        rest = &rest[cut..];
        first = false;
    }
}

/// Serialize contacts as vCard 4.0. Groups ride as `CATEGORIES`;
/// unmodelled lines preserved on import are written back.
pub fn write_vcards(contacts: &[Contact]) -> String {
    let mut out = String::new();
    for c in contacts {
        let mut push = |line: String| fold_vcard_line(&line, &mut out);
        push("BEGIN:VCARD".into());
        push("VERSION:4.0".into());
        push(format!("UID:{}", vcard_escape(&c.id)));
        push(format!("FN:{}", vcard_escape(&c.label())));
        if !c.family_name.is_empty() || !c.given_name.is_empty() {
            push(format!(
                "N:{};{};;;",
                vcard_escape(&c.family_name),
                vcard_escape(&c.given_name)
            ));
        }
        for e in &c.emails {
            let pref = if e.preferred { ";PREF=1" } else { "" };
            push(format!(
                "EMAIL;TYPE={}{}:{}",
                e.kind.label(),
                pref,
                vcard_escape(&e.address)
            ));
        }
        for p in &c.phones {
            push(format!(
                "TEL;TYPE={}:{}",
                p.kind.label(),
                vcard_escape(&p.number)
            ));
        }
        if !c.organization.is_empty() {
            push(format!("ORG:{}", vcard_escape(&c.organization)));
        }
        if !c.title.is_empty() {
            push(format!("TITLE:{}", vcard_escape(&c.title)));
        }
        if !c.notes.is_empty() {
            push(format!("NOTE:{}", vcard_escape(&c.notes)));
        }
        if let Some(bday) = c.birthday {
            push(format!("BDAY:{}", bday.to_vcard()));
        }
        if let Some(anniv) = c.anniversary {
            push(format!("ANNIVERSARY:{}", anniv.to_vcard()));
        }
        {
            let mut cats: Vec<String> = c.groups.clone();
            for cat in &c.categories {
                if !cats.contains(cat) {
                    cats.push(cat.clone());
                }
            }
            if !cats.is_empty() {
                let cats: Vec<String> = cats.iter().map(|g| vcard_escape(g)).collect();
                push(format!("CATEGORIES:{}", cats.join(",")));
            }
        }
        if let Some(photo) = &c.photo_ref {
            // Only plain URIs are written from the modelled
            // field; binary PHOTO lines preserved verbatim
            // in extra_vcard_lines are written below and
            // must not be duplicated.
            let lower = photo.to_ascii_lowercase();
            if (lower.starts_with("https://") || lower.starts_with("http://"))
                && !c
                    .extra_vcard_lines
                    .iter()
                    .any(|l| l.to_ascii_uppercase().starts_with("PHOTO"))
            {
                push(format!("PHOTO;VALUE=URI:{}", photo));
            }
        }
        for line in &c.extra_vcard_lines {
            // Verbatim, but never let a preserved line break out
            // into a new card structure.
            let safe: String = line.chars().filter(|ch| !ch.is_control()).collect();
            if !safe.trim().is_empty()
                && !safe.to_ascii_uppercase().starts_with("BEGIN:")
                && !safe.to_ascii_uppercase().starts_with("END:")
            {
                push(safe);
            }
        }
        push("END:VCARD".into());
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContactImportReport {
    pub imported: usize,
    pub skipped: usize,
    pub warnings: Vec<String>,
}

/// Parse vCard 3.0/4.0 text (bounded). Cards without a name and
/// without an e-mail are skipped and counted; unmodelled
/// properties are preserved on the contact.
pub fn parse_vcards(input: &str) -> (Vec<Contact>, ContactImportReport) {
    let mut report = ContactImportReport::default();
    if input.len() > MAX_IMPORT_BYTES {
        report
            .warnings
            .push("import exceeds size cap; nothing read".into());
        return (Vec::new(), report);
    }
    // Unfold continuation lines (leading space/tab).
    let mut lines: Vec<String> = Vec::new();
    for raw in input.lines() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if (raw.starts_with(' ') || raw.starts_with('\t')) && !lines.is_empty() {
            let last = lines.last_mut().expect("checked non-empty");
            last.push_str(&raw[1..]);
        } else {
            lines.push(raw.to_string());
        }
    }
    let mut contacts = Vec::new();
    let mut current: Option<Contact> = None;
    for line in &lines {
        let upper = line.to_ascii_uppercase();
        if upper == "BEGIN:VCARD" {
            current = Some(Contact::default());
            continue;
        }
        if upper == "END:VCARD" {
            if let Some(mut c) = current.take() {
                c.sanitize();
                if c.display_name.is_empty()
                    && c.given_name.is_empty()
                    && c.family_name.is_empty()
                    && c.emails.is_empty()
                {
                    report.skipped += 1;
                } else if contacts.len() >= MAX_CONTACTS {
                    report.skipped += 1;
                } else {
                    contacts.push(c);
                }
            }
            continue;
        }
        let Some(c) = current.as_mut() else { continue };
        let Some((lhs, value)) = line.split_once(':') else {
            continue;
        };
        // Strip group prefix (item1.EMAIL) and parameters.
        let mut lhs_parts = lhs.split(';');
        let raw_name = lhs_parts.next().unwrap_or("");
        let name = raw_name
            .rsplit('.')
            .next()
            .unwrap_or(raw_name)
            .to_ascii_uppercase();
        let params: Vec<String> = lhs_parts.map(|p| p.to_ascii_uppercase()).collect();
        let type_param = params
            .iter()
            .find_map(|p| p.strip_prefix("TYPE=").map(str::to_string))
            .unwrap_or_default();
        match name.as_str() {
            "VERSION" => {}
            "UID" => c.id = clamp(&vcard_unescape(value), MAX_FIELD_CHARS),
            "FN" => c.display_name = clamp(&vcard_unescape(value), MAX_FIELD_CHARS),
            "N" => {
                let fields: Vec<&str> = value.split(';').collect();
                if let Some(f) = fields.first() {
                    c.family_name = clamp(&vcard_unescape(f), MAX_FIELD_CHARS);
                }
                if let Some(g) = fields.get(1) {
                    c.given_name = clamp(&vcard_unescape(g), MAX_FIELD_CHARS);
                }
            }
            "EMAIL" => {
                if c.emails.len() < MAX_EMAILS_PER_CONTACT {
                    let preferred = params.iter().any(|p| p == "PREF=1" || p == "PREF")
                        || type_param.contains("pref");
                    c.emails.push(ContactEmail {
                        address: clamp(&vcard_unescape(value), MAX_FIELD_CHARS),
                        kind: EmailKind::from_type(&type_param),
                        preferred,
                    });
                }
            }
            "TEL" => {
                if c.phones.len() < MAX_PHONES_PER_CONTACT {
                    c.phones.push(ContactPhone {
                        number: clamp(
                            value.trim().strip_prefix("tel:").unwrap_or(value.trim()),
                            MAX_FIELD_CHARS,
                        ),
                        kind: EmailKind::from_type(&type_param),
                    });
                }
            }
            "ORG" => {
                let org = value.split(';').next().unwrap_or(value);
                c.organization = clamp(&vcard_unescape(org), MAX_FIELD_CHARS);
            }
            "TITLE" => c.title = clamp(&vcard_unescape(value), MAX_FIELD_CHARS),
            "NOTE" => c.notes = clamp(&vcard_unescape(value), MAX_NOTES_CHARS),
            "CATEGORIES" => {
                for cat in value.split(',') {
                    let cat = clamp(&vcard_unescape(cat), MAX_FIELD_CHARS);
                    if !cat.is_empty() && !c.groups.contains(&cat) {
                        c.groups.push(cat.clone());
                    }
                    if !cat.is_empty() && !c.categories.contains(&cat) {
                        c.categories.push(cat);
                    }
                }
            }
            "BDAY" => c.birthday = ContactDate::parse_vcard(value),
            "ANNIVERSARY" => c.anniversary = ContactDate::parse_vcard(value),
            "PHOTO" => {
                let v = value.trim();
                let lower = v.to_ascii_lowercase();
                if lower.starts_with("https://") || lower.starts_with("http://") {
                    c.photo_ref = Some(clamp(v, MAX_FIELD_CHARS));
                } else {
                    // Binary/base64 or data: photo: keep a
                    // bounded reference summary and preserve
                    // the raw line verbatim for round-trip.
                    c.photo_ref = Some(format!("data:image ({} chars, preserved)", v.len()));
                    if c.extra_vcard_lines.len() < 64 {
                        c.extra_vcard_lines.push(line.clone());
                    }
                }
            }
            _ => {
                if c.extra_vcard_lines.len() < 64 {
                    c.extra_vcard_lines.push(line.clone());
                }
            }
        }
    }
    report.imported = contacts.len();
    (contacts, report)
}

/// Import parsed contacts into a book: e-mails already present
/// are skipped (named in warnings), never duplicated.
pub fn import_contacts(
    book: &mut AddressBook,
    incoming: Vec<Contact>,
    now_unix: i64,
) -> ContactImportReport {
    let mut report = ContactImportReport::default();
    for c in incoming {
        match book.add(c, now_unix) {
            Ok(_) => report.imported += 1,
            Err(e) => {
                report.skipped += 1;
                if report.warnings.len() < 50 {
                    report.warnings.push(e.to_string());
                }
            }
        }
    }
    report
}

// ---------------- CSV ----------------

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// CSV with a header row; one row per contact (preferred e-mail
/// plus the rest in `other_emails`, `;`-joined).
pub fn write_contacts_csv(contacts: &[Contact]) -> String {
    let mut out = String::from(
        "name,given_name,family_name,email,other_emails,phone,organization,title,groups,favorite\n",
    );
    for c in contacts {
        let preferred = c
            .preferred_email()
            .map(|e| e.address.clone())
            .unwrap_or_default();
        let others: Vec<&str> = c
            .emails
            .iter()
            .filter(|e| e.address != preferred)
            .map(|e| e.address.as_str())
            .collect();
        let phone = c
            .phones
            .first()
            .map(|p| p.number.clone())
            .unwrap_or_default();
        let row = [
            csv_escape(&c.label()),
            csv_escape(&c.given_name),
            csv_escape(&c.family_name),
            csv_escape(&preferred),
            csv_escape(&others.join(";")),
            csv_escape(&phone),
            csv_escape(&c.organization),
            csv_escape(&c.title),
            csv_escape(&c.groups.join(";")),
            if c.favorite { "1".into() } else { "0".into() },
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                '\r' => {}
                _ => field.push(c),
            }
        }
        if rows.len() > MAX_CONTACTS + 1 {
            break;
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// Parse CSV in the [`write_contacts_csv`] shape (header row
/// required, column order as written; unknown extra columns are
/// ignored). Rows without a name and e-mail are skipped.
pub fn parse_contacts_csv(input: &str) -> (Vec<Contact>, ContactImportReport) {
    let mut report = ContactImportReport::default();
    if input.len() > MAX_IMPORT_BYTES {
        report
            .warnings
            .push("import exceeds size cap; nothing read".into());
        return (Vec::new(), report);
    }
    let rows = parse_csv_rows(input);
    let mut contacts = Vec::new();
    for row in rows.iter().skip(1) {
        let get = |i: usize| row.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
        let mut c = Contact::default();
        c.display_name = clamp(&get(0), MAX_FIELD_CHARS);
        c.given_name = clamp(&get(1), MAX_FIELD_CHARS);
        c.family_name = clamp(&get(2), MAX_FIELD_CHARS);
        if plausible_email(&get(3)) {
            c.emails.push(ContactEmail {
                address: get(3),
                kind: EmailKind::Home,
                preferred: true,
            });
        }
        for extra in get(4).split(';') {
            let extra = extra.trim();
            if plausible_email(extra) && c.emails.len() < MAX_EMAILS_PER_CONTACT {
                c.emails.push(ContactEmail {
                    address: extra.to_string(),
                    kind: EmailKind::Other,
                    preferred: false,
                });
            }
        }
        if !get(5).is_empty() {
            c.phones.push(ContactPhone {
                number: clamp(&get(5), MAX_FIELD_CHARS),
                kind: EmailKind::Home,
            });
        }
        c.organization = clamp(&get(6), MAX_FIELD_CHARS);
        c.title = clamp(&get(7), MAX_FIELD_CHARS);
        for g in get(8).split(';') {
            let g = g.trim();
            if !g.is_empty() {
                c.groups.push(clamp(g, MAX_FIELD_CHARS));
            }
        }
        c.favorite = matches!(get(9).as_str(), "1" | "true" | "yes");
        c.sanitize();
        if c.display_name.is_empty() && c.emails.is_empty() {
            report.skipped += 1;
        } else {
            contacts.push(c);
        }
    }
    report.imported = contacts.len();
    (contacts, report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Flags;

    fn contact(name: &str, email: &str) -> Contact {
        let mut c = Contact::new("", name);
        c.emails.push(ContactEmail {
            address: email.into(),
            kind: EmailKind::Work,
            preferred: true,
        });
        c
    }

    fn message(from: &str, to: &[&str], date: i64) -> Message {
        Message {
            id: "1".into(),
            account_id: "1".into(),
            folder_id: "1".into(),
            message_id_header: None,
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(Some("Sender Name"), from),
            to: to.iter().map(|t| Address::new(None, t)).collect(),
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "hi".into(),
            date_unix: date,
            body_text: String::new(),
            body_html: None,
            flags: Flags::default(),
            attachments: Vec::new(),
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: None,
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    #[test]
    fn plausible_email_typo_guard() {
        assert!(plausible_email("jane.doe@example.co.uk"));
        assert!(!plausible_email("jane@example"));
        assert!(!plausible_email("jane doe@example.com"));
        assert!(!plausible_email("@example.com"));
        assert!(!plausible_email("jane@@example.com"));
        assert!(!plausible_email("jane@-example.com"));
    }

    #[test]
    fn add_assigns_id_and_refuses_duplicate_email() {
        let mut book = AddressBook::new();
        let id = book
            .add(contact("Jane Doe", "jane@example.com"), 100)
            .unwrap();
        assert_eq!(id, "c1");
        let err = book
            .add(contact("Janet", "JANE@example.com"), 101)
            .unwrap_err();
        assert!(matches!(err, ContactError::DuplicateEmail { .. }));
        assert_eq!(book.contacts.len(), 1);
    }

    #[test]
    fn groups_expand_and_name_skipped() {
        let mut book = AddressBook::new();
        let mut a = contact("Ann A", "ann@example.com");
        a.groups = vec!["Team".into()];
        book.add(a, 1).unwrap();
        let mut b = Contact::new("", "No Mail");
        b.groups = vec!["Team".into()];
        book.add(b, 1).unwrap();
        let (addrs, skipped) = book.expand_group("team");
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].email, "ann@example.com");
        assert_eq!(skipped, vec!["No Mail".to_string()]);
        assert_eq!(book.groups.len(), 1);
        assert_eq!(book.groups[0].member_ids.len(), 2);
    }

    #[test]
    fn merge_unions_and_removes() {
        let mut book = AddressBook::new();
        let keep = book
            .add(contact("Jane Doe", "jane@example.com"), 1)
            .unwrap();
        let mut other = contact("Jane D", "jane@work.example.com");
        other.groups = vec!["Team".into()];
        other.notes = "met at conf".into();
        let other_id = book.add(other, 1).unwrap();
        book.merge(&keep, &other_id, 2).unwrap();
        assert_eq!(book.contacts.len(), 1);
        let merged = book.contact(&keep).unwrap();
        assert_eq!(merged.emails.len(), 2);
        assert!(merged.notes.contains("met at conf"));
        assert_eq!(book.group_members("Team").len(), 1);
    }

    #[test]
    fn duplicate_candidates_same_name_domain() {
        let mut book = AddressBook::new();
        book.add(contact("Jane Doe", "jane@example.com"), 1)
            .unwrap();
        book.add(contact("Jane Doe", "j.doe@example.com"), 1)
            .unwrap();
        book.add(contact("Bob Ray", "bob@other.example.org"), 1)
            .unwrap();
        let dupes = book.duplicate_candidates();
        assert_eq!(dupes.len(), 1);
    }

    #[test]
    fn autocomplete_ranks_history_and_groups() {
        let mut book = AddressBook::new();
        let mut a = contact("Jane Doe", "jane@example.com");
        a.groups = vec!["Janitors".into()];
        book.add(a, 1).unwrap();
        book.add(contact("Janet Roe", "janet@example.com"), 1)
            .unwrap();
        let mut counts = BTreeMap::new();
        counts.insert("janet@example.com".to_string(), 40u32);
        let hits = autocomplete(&book, "jan", &counts, 10);
        assert_eq!(hits[0].email, "janet@example.com");
        assert!(hits.iter().any(|h| h.group.as_deref() == Some("Janitors")));
        assert!(autocomplete(&book, "  ", &counts, 10).is_empty());
    }

    #[test]
    fn history_and_suggestions_exclude_own_and_known() {
        let mut book = AddressBook::new();
        book.add(contact("Known Person", "known@example.com"), 1)
            .unwrap();
        let msgs = vec![
            message("new@example.com", &["me@example.com"], 10),
            message("new@example.com", &["known@example.com"], 20),
            message("me@example.com", &["new@example.com"], 30),
        ];
        let counts = history_counts(&msgs, &["me@example.com"]);
        assert_eq!(counts.get("new@example.com"), Some(&3));
        assert!(!counts.contains_key("me@example.com"));
        let sugg = suggest_contacts(&book, &msgs, &["me@example.com"]);
        assert_eq!(sugg.len(), 1);
        assert_eq!(sugg[0].email, "new@example.com");
        assert_eq!(sugg[0].last_seen_unix, 30);
    }

    #[test]
    fn vcard_round_trip_preserves_unknown_lines() {
        let mut c = contact("Doe, Jane", "jane@example.com");
        c.id = "uid-1".into();
        c.given_name = "Jane".into();
        c.family_name = "Doe".into();
        c.groups = vec!["Team".into()];
        c.notes = "line one\nline two; semi".into();
        c.extra_vcard_lines = vec!["X-CUSTOM-THING:keep-me".into()];
        let text = write_vcards(std::slice::from_ref(&c));
        assert!(text.contains("FN:Doe\\, Jane"));
        let (parsed, report) = parse_vcards(&text);
        assert_eq!(report.imported, 1);
        let back = &parsed[0];
        assert_eq!(back.id, "uid-1");
        assert_eq!(back.display_name, "Doe, Jane");
        assert_eq!(back.groups, vec!["Team".to_string()]);
        assert_eq!(back.notes, "line one\nline two; semi");
        assert!(back
            .extra_vcard_lines
            .iter()
            .any(|l| l.contains("X-CUSTOM-THING")));
        assert!(back.emails[0].preferred);
    }

    #[test]
    fn vcard3_import_with_group_prefix_and_folding() {
        let text = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Long Name That Is Folded Acr\r\n oss Lines\r\nitem1.EMAIL;TYPE=WORK:jane@work.example.com\r\nTEL;TYPE=CELL:+1 555 0100\r\nEND:VCARD\r\nBEGIN:VCARD\r\nVERSION:3.0\r\nEND:VCARD\r\n";
        let (parsed, report) = parse_vcards(text);
        assert_eq!(parsed.len(), 1);
        assert_eq!(report.skipped, 1);
        assert!(parsed[0].display_name.contains("Across Lines"));
        assert_eq!(parsed[0].emails[0].kind, EmailKind::Work);
        assert_eq!(parsed[0].phones.len(), 1);
    }

    #[test]
    fn csv_round_trip_with_quoting() {
        let mut c = contact("Doe, Jane", "jane@example.com");
        c.organization = "Example, Inc.".into();
        c.groups = vec!["Team".into(), "Board".into()];
        c.favorite = true;
        let csv = write_contacts_csv(std::slice::from_ref(&c));
        let (parsed, report) = parse_contacts_csv(&csv);
        assert_eq!(report.imported, 1);
        assert_eq!(parsed[0].display_name, "Doe, Jane");
        assert_eq!(parsed[0].organization, "Example, Inc.");
        assert_eq!(parsed[0].groups.len(), 2);
        assert!(parsed[0].favorite);
    }

    #[test]
    fn import_skips_existing_emails_with_warnings() {
        let mut book = AddressBook::new();
        book.add(contact("Jane Doe", "jane@example.com"), 1)
            .unwrap();
        let incoming = vec![
            contact("Jane Again", "jane@example.com"),
            contact("Bob Ray", "bob@example.com"),
        ];
        let report = import_contacts(&mut book, incoming, 2);
        assert_eq!(report.imported, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(book.contacts.len(), 2);
    }

    #[test]
    fn search_favorites_first() {
        let mut book = AddressBook::new();
        book.add(contact("Ann A", "ann@example.com"), 1).unwrap();
        let mut z = contact("Ann Z", "annz@example.com");
        z.favorite = true;
        book.add(z, 1).unwrap();
        let hits = book.search("ann");
        assert_eq!(hits[0].label(), "Ann Z");
    }
}
