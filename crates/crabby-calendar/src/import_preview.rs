//! Calendar Leap-29: ICS import dedupe + conflict resolution
//! preview. Before this module, `--ics` import merged by UID
//! silently; now every incoming component is classified
//! against the store first:
//!
//! * `New` — UID not present;
//! * `Duplicate` — same UID, same SEQUENCE, same content;
//! * `Updated` — same UID, higher SEQUENCE, changed content;
//! * `Conflicting` — same UID, changed content at the same or
//!   lower SEQUENCE (someone edited both copies).
//!
//! The user chooses per item (keep existing / replace / keep
//! both under a new UID) or in bulk; defaults are safe
//! (duplicate: keep existing, updated: replace, conflicting:
//! keep existing). Nothing is overwritten silently: applying
//! returns a report of exactly what changed.

use crate::caldav_sync::event_content_hash;
use crate::model::{Calendar, CalendarStore, Event};

/// Most incoming components one preview classifies.
pub const MAX_IMPORT_PREVIEW_ITEMS: usize = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportClass {
    New,
    Duplicate,
    Updated,
    Conflicting,
}

impl ImportClass {
    pub fn as_str(self) -> &'static str {
        match self {
            ImportClass::New => "new",
            ImportClass::Duplicate => "duplicate",
            ImportClass::Updated => "updated",
            ImportClass::Conflicting => "conflicting",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ImportClass::New => "New",
            ImportClass::Duplicate => "Duplicate",
            ImportClass::Updated => "Updated",
            ImportClass::Conflicting => "Conflicting",
        }
    }
    pub fn default_choice(self) -> ImportChoice {
        match self {
            ImportClass::New => ImportChoice::Replace,
            ImportClass::Duplicate => ImportChoice::KeepExisting,
            ImportClass::Updated => ImportChoice::Replace,
            ImportClass::Conflicting => ImportChoice::KeepExisting,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportChoice {
    KeepExisting,
    /// Insert (New) or overwrite the existing component.
    Replace,
    /// Keep both: incoming lands under a fresh UID.
    KeepBoth,
}

impl ImportChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            ImportChoice::KeepExisting => "keep_existing",
            ImportChoice::Replace => "replace",
            ImportChoice::KeepBoth => "keep_both",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ImportChoice::KeepExisting => "Keep existing",
            ImportChoice::Replace => "Replace",
            ImportChoice::KeepBoth => "Keep both",
        }
    }
    pub fn next(self) -> ImportChoice {
        match self {
            ImportChoice::KeepExisting => ImportChoice::Replace,
            ImportChoice::Replace => ImportChoice::KeepBoth,
            ImportChoice::KeepBoth => ImportChoice::KeepExisting,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportPreviewItem {
    pub uid: String,
    pub title: String,
    pub class: ImportClass,
    pub existing_sequence: Option<u32>,
    pub incoming_sequence: u32,
    pub existing_title: Option<String>,
    pub choice: ImportChoice,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportPreview {
    pub items: Vec<ImportPreviewItem>,
    pub new_count: usize,
    pub duplicate_count: usize,
    pub updated_count: usize,
    pub conflicting_count: usize,
    pub truncated: bool,
}

impl ImportPreview {
    pub fn summary(&self) -> String {
        format!(
            "{} new, {} duplicate, {} updated, {} conflicting; nothing is overwritten until you apply",
            self.new_count, self.duplicate_count, self.updated_count, self.conflicting_count
        )
    }
    /// Bulk choice: apply one choice to every item of a class
    /// (or all items when `class` is None).
    pub fn set_bulk_choice(&mut self, class: Option<ImportClass>, choice: ImportChoice) {
        for item in &mut self.items {
            if class.is_none() || class == Some(item.class) {
                // KeepBoth is meaningless for a brand-new UID;
                // it degrades to a plain insert.
                item.choice = if item.class == ImportClass::New && choice == ImportChoice::KeepBoth
                {
                    ImportChoice::Replace
                } else {
                    choice
                };
            }
        }
    }
}

fn content_hash(event: &Event) -> String {
    // Same dummy calendar both sides so the hash compares the
    // component, not which calendar it sits in.
    let dummy = Calendar::new("import-preview", "Import preview", "#000000");
    let mut probe = event.clone();
    probe.calendar_id = dummy.id.clone();
    event_content_hash(&dummy, &probe)
}

/// Classify incoming components against the store. Matching
/// is by UID + RECURRENCE-ID (an override matches its own
/// component, not the series master).
pub fn classify_import(store: &CalendarStore, incoming: &[Event]) -> ImportPreview {
    let mut preview = ImportPreview {
        truncated: incoming.len() > MAX_IMPORT_PREVIEW_ITEMS,
        ..ImportPreview::default()
    };
    for event in incoming.iter().take(MAX_IMPORT_PREVIEW_ITEMS) {
        let existing = store
            .events
            .iter()
            .find(|e| e.uid() == event.uid() && e.recurrence_id == event.recurrence_id);
        let (class, detail) = match existing {
            None => (ImportClass::New, "UID not in the store".to_string()),
            Some(old) => {
                let same_content = content_hash(old) == content_hash(event);
                if same_content && old.sequence == event.sequence {
                    (
                        ImportClass::Duplicate,
                        "identical content and SEQUENCE".into(),
                    )
                } else if event.sequence > old.sequence {
                    (
                        ImportClass::Updated,
                        format!("SEQUENCE {} replaces {}", event.sequence, old.sequence),
                    )
                } else if same_content {
                    (
                        ImportClass::Duplicate,
                        "identical content (SEQUENCE differs only)".into(),
                    )
                } else {
                    (
                        ImportClass::Conflicting,
                        format!(
                            "content differs at SEQUENCE {} vs stored {}",
                            event.sequence, old.sequence
                        ),
                    )
                }
            }
        };
        match class {
            ImportClass::New => preview.new_count += 1,
            ImportClass::Duplicate => preview.duplicate_count += 1,
            ImportClass::Updated => preview.updated_count += 1,
            ImportClass::Conflicting => preview.conflicting_count += 1,
        }
        preview.items.push(ImportPreviewItem {
            uid: event.uid().to_string(),
            title: event.title.clone(),
            class,
            existing_sequence: existing.map(|e| e.sequence),
            incoming_sequence: event.sequence,
            existing_title: existing.map(|e| e.title.clone()),
            choice: class.default_choice(),
            detail,
        });
    }
    preview
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportApplyReport {
    pub inserted: usize,
    pub replaced: usize,
    pub kept_both: usize,
    pub skipped: usize,
}

impl ImportApplyReport {
    pub fn summary(&self) -> String {
        format!(
            "import applied: {} inserted, {} replaced, {} kept both, {} skipped",
            self.inserted, self.replaced, self.kept_both, self.skipped
        )
    }
}

/// Apply the preview's choices to the store. Incoming events
/// land in `target_calendar_id`. KeepBoth mints a fresh UID
/// (`<uid>-copy-<n>`, collision-checked) and a fresh internal
/// id. The preview and incoming slice must align by index
/// (both from [`classify_import`] over the same slice).
pub fn apply_import(
    store: &mut CalendarStore,
    incoming: &[Event],
    preview: &ImportPreview,
    target_calendar_id: &str,
) -> ImportApplyReport {
    let mut report = ImportApplyReport::default();
    for (event, item) in incoming.iter().zip(&preview.items) {
        match item.choice {
            ImportChoice::KeepExisting => report.skipped += 1,
            ImportChoice::Replace => {
                let mut fresh = event.clone();
                fresh.calendar_id = target_calendar_id.to_string();
                if let Some(pos) = store
                    .events
                    .iter()
                    .position(|e| e.uid() == event.uid() && e.recurrence_id == event.recurrence_id)
                {
                    // Preserve the stored internal id so local
                    // references (reminders, exceptions) hold.
                    fresh.id = store.events[pos].id.clone();
                    store.events[pos] = fresh;
                    report.replaced += 1;
                } else {
                    if store.events.iter().any(|e| e.id == fresh.id) {
                        fresh.id = format!("{}-imported", fresh.id);
                    }
                    store.events.push(fresh);
                    report.inserted += 1;
                }
            }
            ImportChoice::KeepBoth => {
                let mut fresh = event.clone();
                fresh.calendar_id = target_calendar_id.to_string();
                let mut n = 1u32;
                loop {
                    let candidate = format!("{}-copy-{n}", event.uid());
                    if !store.events.iter().any(|e| e.uid() == candidate) {
                        fresh.uid = candidate.clone();
                        fresh.id = candidate;
                        break;
                    }
                    n += 1;
                }
                store.events.push(fresh);
                report.kept_both += 1;
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::{Date, DateTime};

    fn dt(h: u32) -> DateTime {
        DateTime::at(Date::new(2026, 12, 15).unwrap(), h, 0)
    }

    fn event(uid: &str, title: &str, sequence: u32) -> Event {
        let mut e = Event::new(uid, "personal", title, dt(9), dt(10));
        e.uid = uid.into();
        e.sequence = sequence;
        e
    }

    fn store() -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("personal", "Personal", "#F06423"));
        store.events = vec![
            event("a@x", "Standup", 1),
            event("b@x", "Review", 2),
            event("c@x", "Planning", 3),
        ];
        store
    }

    #[test]
    fn classification_covers_all_four_classes() {
        let store = store();
        let incoming = vec![
            event("d@x", "New thing", 0),
            event("a@x", "Standup", 1),
            event("b@x", "Review (moved)", 3),
            event("c@x", "Planning (edited elsewhere)", 3),
        ];
        let preview = classify_import(&store, &incoming);
        assert_eq!(preview.new_count, 1);
        assert_eq!(preview.duplicate_count, 1);
        assert_eq!(preview.updated_count, 1);
        assert_eq!(preview.conflicting_count, 1);
        // Safe defaults.
        assert_eq!(preview.items[1].choice, ImportChoice::KeepExisting);
        assert_eq!(preview.items[2].choice, ImportChoice::Replace);
        assert_eq!(preview.items[3].choice, ImportChoice::KeepExisting);
    }

    #[test]
    fn apply_respects_choices_and_keep_both_mints_uid() {
        let mut store = store();
        let incoming = vec![
            event("d@x", "New thing", 0),
            event("b@x", "Review (moved)", 3),
            event("c@x", "Planning (edited elsewhere)", 3),
        ];
        let mut preview = classify_import(&store, &incoming);
        preview.items[2].choice = ImportChoice::KeepBoth;
        let report = apply_import(&mut store, &incoming, &preview, "personal");
        assert_eq!(report.inserted, 1);
        assert_eq!(report.replaced, 1);
        assert_eq!(report.kept_both, 1);
        assert!(store.events.iter().any(|e| e.uid() == "c@x-copy-1"));
        assert_eq!(
            store
                .events
                .iter()
                .find(|e| e.uid() == "b@x")
                .unwrap()
                .title,
            "Review (moved)"
        );
        // Original conflicting copy untouched.
        assert_eq!(
            store
                .events
                .iter()
                .find(|e| e.uid() == "c@x")
                .unwrap()
                .title,
            "Planning"
        );
    }

    #[test]
    fn bulk_choice_and_lower_sequence_conflict() {
        let store = store();
        let incoming = vec![event("c@x", "Old edit", 1), event("a@x", "Standup", 1)];
        let mut preview = classify_import(&store, &incoming);
        assert_eq!(preview.items[0].class, ImportClass::Conflicting);
        preview.set_bulk_choice(None, ImportChoice::KeepExisting);
        assert!(preview
            .items
            .iter()
            .all(|i| i.choice == ImportChoice::KeepExisting));
    }
}
