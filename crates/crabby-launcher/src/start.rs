//! Start-menu depth: pin groups (folders), the Recommended
//! section, all-apps letter jump, section keyboard navigation,
//! and the power/user menu model.
//!
//! The launcher had pinned/recent/frequent lists but Start had
//! no grouping (Windows 11 folders / GNOME app folders), no
//! Recommended merge of recent apps + recent files, no letter
//! jump for All apps, and no shared model for the power/user
//! menu the shell draws. This module is that layer; persistence
//! of groups rides in `LauncherPrefs` (see `persist`).
//!
//! Honest limits: power actions are plans with confirm flags,
//! never executed here (same rule as the shell core session
//! menu); recent files are supplied by the caller (the shell /
//! Explorer recent store), this crate does not scan the disk
//! for them.

use crate::registry::Registry;

/// A named group of pinned app ids, in display order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinGroup {
    pub name: String,
    pub app_ids: Vec<String>,
}

pub const MAX_PIN_GROUPS: usize = 24;
pub const MAX_GROUP_NAME_CHARS: usize = 48;

/// Ordered pin groups. An app id lives in at most one group;
/// pinned apps in no group are "ungrouped" and render first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartLayout {
    pub groups: Vec<PinGroup>,
}

fn valid_group_name(name: &str) -> Result<&str, String> {
    // ASCII-space padding only: Unicode whitespace (NBSP etc.)
    // is not trimmed into a name and never lives inside one,
    // so a group cannot spoof another by invisible spacing.
    let name = name.trim_matches(' ');
    if name.is_empty() {
        return Err("group name is empty".into());
    }
    if name.chars().count() > MAX_GROUP_NAME_CHARS {
        return Err(format!(
            "group name is longer than {MAX_GROUP_NAME_CHARS} characters"
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || (c.is_whitespace() && c != ' ') || crate::is_format_spoof(c))
    {
        return Err("group name contains control or format characters".into());
    }
    Ok(name)
}

impl StartLayout {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn group_of(&self, app_id: &str) -> Option<usize> {
        self.groups
            .iter()
            .position(|g| g.app_ids.iter().any(|id| id == app_id))
    }

    pub fn create_group(&mut self, name: &str) -> Result<usize, String> {
        let name = valid_group_name(name)?;
        if self.groups.len() >= MAX_PIN_GROUPS {
            return Err(format!("at most {MAX_PIN_GROUPS} pin groups"));
        }
        if self
            .groups
            .iter()
            .any(|g| g.name.eq_ignore_ascii_case(name))
        {
            return Err(format!("a group named {name:?} already exists"));
        }
        self.groups.push(PinGroup {
            name: name.to_string(),
            app_ids: Vec::new(),
        });
        Ok(self.groups.len() - 1)
    }

    pub fn rename_group(&mut self, index: usize, name: &str) -> Result<(), String> {
        // Same validation as create: a rename must not smuggle
        // in a name persistence would silently drop.
        let name = valid_group_name(name)?;
        if self
            .groups
            .iter()
            .enumerate()
            .any(|(i, g)| i != index && g.name.eq_ignore_ascii_case(name))
        {
            return Err(format!("a group named {name:?} already exists"));
        }
        let group = self
            .groups
            .get_mut(index)
            .ok_or_else(|| format!("no pin group {index}"))?;
        group.name = name.to_string();
        Ok(())
    }

    /// Delete a group; its apps become ungrouped (never
    /// unpinned). Returns the released app ids.
    pub fn delete_group(&mut self, index: usize) -> Result<Vec<String>, String> {
        if index >= self.groups.len() {
            return Err(format!("no pin group {index}"));
        }
        Ok(self.groups.remove(index).app_ids)
    }

    /// Move an app into a group (or out of all groups with
    /// `None`). Removes it from its previous group first, so
    /// the one-group invariant always holds.
    pub fn move_app(&mut self, app_id: &str, group: Option<usize>) -> Result<(), String> {
        if crate::persist::clean_app_id(app_id).is_none() {
            return Err(format!("invalid app id {app_id:?}"));
        }
        if let Some(g) = group {
            if g >= self.groups.len() {
                return Err(format!("no pin group {g}"));
            }
        }
        for g in &mut self.groups {
            g.app_ids.retain(|id| id != app_id);
        }
        if let Some(g) = group {
            self.groups[g].app_ids.push(app_id.to_string());
        }
        Ok(())
    }

    /// Reorder groups (drag in Start). Out-of-range is an
    /// error, not a silent clamp, so UI bugs surface.
    pub fn move_group(&mut self, from: usize, to: usize) -> Result<(), String> {
        if from >= self.groups.len() || to >= self.groups.len() {
            return Err("group index out of range".into());
        }
        let group = self.groups.remove(from);
        self.groups.insert(to, group);
        Ok(())
    }

    /// Pinned ids in no group, in pin order.
    pub fn ungrouped<'a>(&self, pinned: &'a [String]) -> Vec<&'a str> {
        pinned
            .iter()
            .map(String::as_str)
            .filter(|id| self.group_of(id).is_none())
            .collect()
    }

    /// Drop group entries that are no longer pinned (or no
    /// longer exist), and empty groups. Returns removed count.
    /// Called on load so a stale prefs file cannot resurrect
    /// unpinned apps inside a folder.
    pub fn prune(&mut self, pinned: &[String]) -> usize {
        let mut removed = 0;
        for g in &mut self.groups {
            let before = g.app_ids.len();
            g.app_ids.retain(|id| pinned.iter().any(|p| p == id));
            removed += before - g.app_ids.len();
        }
        let before = self.groups.len();
        self.groups.retain(|g| !g.app_ids.is_empty());
        removed + (before - self.groups.len())
    }

    /// Serialize as `group\t<escaped name>\t<id,id,...>` lines
    /// (the LauncherPrefs file format extension).
    pub fn serialize_lines(&self) -> String {
        let mut out = String::new();
        for g in &self.groups {
            out.push_str(&format!(
                "group\t{}\t{}\n",
                escape(&g.name),
                g.app_ids.join(",")
            ));
        }
        out
    }

    pub fn parse_line(line: &str) -> Option<PinGroup> {
        let mut parts = line.split('\t');
        if parts.next()? != "group" {
            return None;
        }
        // Exactly the writer shape: group, escaped name, ids
        // (ids may be empty, but the field must be present).
        let name = unescape(parts.next()?)?;
        let ids = parts.next()?;
        if parts.next().is_some() {
            return None; // extra field: not a line we wrote
        }
        if name.is_empty()
            || name != name.trim_matches(' ')
            || name.chars().count() > MAX_GROUP_NAME_CHARS
            || name.chars().any(|c| {
                c.is_control() || (c.is_whitespace() && c != ' ') || crate::is_format_spoof(c)
            })
        {
            return None;
        }
        let app_ids = if ids.is_empty() {
            Vec::new()
        } else {
            let mut v: Vec<String> = Vec::new();
            for id in ids.split(',') {
                let id = crate::persist::clean_app_id(id)?;
                if v.contains(&id) {
                    return None; // duplicate id: not a line we wrote
                }
                v.push(id);
            }
            v
        };
        Some(PinGroup { name, app_ids })
    }
}

fn escape(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace(',', "%2C")
}

/// Strict inverse of `escape`: only the five uppercase escapes
/// the writer emits; a bare/lowercase/unknown `%` escape or a
/// raw comma (which the writer always escapes) is refused
/// rather than repaired into a different group name.
fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '%' => {
                let a = chars.next()?;
                let b = chars.next()?;
                out.push(match (a, b) {
                    ('2', '5') => '%',
                    ('0', '9') => '\t',
                    ('0', 'A') => '\n',
                    ('0', 'D') => '\r',
                    ('2', 'C') => ',',
                    _ => return None,
                });
            }
            ',' | '\t' | '\n' | '\r' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

// ---------- Recommended ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecommendedKind {
    App,
    File,
}

/// A recent file supplied by the caller (Explorer recent
/// store / shell). `path` is display + open target; this crate
/// never reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentFile {
    pub path: String,
    pub opened_unix: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecommendedItem {
    pub kind: RecommendedKind,
    /// App id or file path.
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub at_unix: i64,
    pub score: i64,
}

/// Merge recent apps and recent files into one Recommended
/// list, newest first with a small frecency bonus for apps
/// launched often. Pinned apps can be hidden (Windows hides
/// nothing; GNOME-style layouts prefer hiding duplicates).
/// Future timestamps (clock skew) clamp to `now`.
pub fn recommended(
    reg: &Registry,
    recent_files: &[RecentFile],
    now_unix: i64,
    limit: usize,
    hide_pinned: bool,
) -> Vec<RecommendedItem> {
    let mut out: Vec<RecommendedItem> = Vec::new();
    for (id, usage) in &reg.usage {
        if usage.last_launched_unix <= 0 {
            continue;
        }
        if hide_pinned && reg.is_pinned(id) {
            continue;
        }
        let Some(app) = reg.get(id) else { continue };
        let at = usage.last_launched_unix.min(now_unix);
        // Recency dominates; launches break near-ties.
        let score = at.saturating_add((usage.launches.min(50) as i64) * 60);
        out.push(RecommendedItem {
            kind: RecommendedKind::App,
            id: id.clone(),
            title: app.name.clone(),
            subtitle: "App".into(),
            at_unix: at,
            score,
        });
    }
    for f in recent_files {
        if f.path.trim().is_empty()
            || f.opened_unix <= 0
            || f.path
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c))
        {
            continue;
        }
        let at = f.opened_unix.min(now_unix);
        let title = f
            .path
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&f.path)
            .to_string();
        out.push(RecommendedItem {
            kind: RecommendedKind::File,
            id: f.path.clone(),
            title,
            subtitle: f.path.clone(),
            at_unix: at,
            score: at,
        });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(a.title.cmp(&b.title)));
    // Duplicates need not be adjacent after sorting (same file
    // opened at different times); keep the newest of each.
    let mut seen = std::collections::HashSet::new();
    out.retain(|item| seen.insert((item.kind, item.id.clone())));
    out.truncate(limit);
    out
}

// ---------- All-apps letter jump ----------

/// First index per initial letter over name-sorted apps, for
/// the All-apps A-Z jump rail. Non-letter initials group
/// under '#', which sorts first.
pub fn letter_index(names: &[&str]) -> Vec<(char, usize)> {
    let mut out: Vec<(char, usize)> = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let key = name
            .trim_start()
            .chars()
            .next()
            .filter(|c| c.is_alphabetic())
            .and_then(|c| c.to_uppercase().next())
            .unwrap_or('#');
        if !out.iter().any(|(k, _)| *k == key) {
            out.push((key, i));
        }
    }
    out
}

// ---------- Start section keyboard navigation ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartSection {
    Search,
    Pinned,
    Recommended,
    AllApps,
    UserPower,
}

/// Keyboard focus across Start sections: Tab moves section to
/// section (skipping empty ones), arrows move inside the
/// section grid. The GUI renders `section`/`index`; this
/// model owns the movement rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartFocus {
    pub section: StartSection,
    pub index: usize,
    /// Item counts per section, in tab order.
    counts: [(StartSection, usize); 5],
    pub cols: usize,
}

impl StartFocus {
    pub fn new(pinned: usize, recommended: usize, all_apps: usize, cols: usize) -> Self {
        StartFocus {
            section: StartSection::Search,
            index: 0,
            counts: [
                (StartSection::Search, 1),
                (StartSection::Pinned, pinned),
                (StartSection::Recommended, recommended),
                (StartSection::AllApps, all_apps),
                (StartSection::UserPower, 2),
            ],
            cols: cols.max(1),
        }
    }

    fn count(&self, section: StartSection) -> usize {
        self.counts
            .iter()
            .find(|(s, _)| *s == section)
            .map(|(_, n)| *n)
            .unwrap_or(0)
    }

    pub fn tab(&mut self, forward: bool) -> StartSection {
        let order: Vec<StartSection> = self
            .counts
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(s, _)| *s)
            .collect();
        if order.is_empty() {
            return self.section;
        }
        let pos = order.iter().position(|s| *s == self.section).unwrap_or(0);
        let next = if forward {
            (pos + 1) % order.len()
        } else {
            (pos + order.len() - 1) % order.len()
        };
        self.section = order[next];
        self.index = 0;
        self.section
    }

    pub fn move_right(&mut self) -> usize {
        let n = self.count(self.section);
        self.index = if n > 0 {
            self.index.saturating_add(1).min(n - 1)
        } else {
            0
        };
        self.index
    }
    pub fn move_left(&mut self) -> usize {
        self.index = self.index.saturating_sub(1);
        self.index
    }
    pub fn move_down(&mut self) -> usize {
        let n = self.count(self.section);
        if n == 0 {
            self.index = 0;
        } else if self.index.saturating_add(self.cols) < n {
            self.index = self.index.saturating_add(self.cols);
        } else {
            self.index = self.index.min(n - 1);
        }
        self.index
    }
    pub fn move_up(&mut self) -> usize {
        self.index = self.index.saturating_sub(self.cols);
        self.index
    }
}

// ---------- power / user menu ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerMenuItem {
    pub id: &'static str,
    pub label: &'static str,
    pub requires_confirm: bool,
    pub destructive: bool,
}

/// Start power menu. Sign-out/restart/shut-down confirm;
/// lock/sleep do not. Execution is the session backend's job
/// (logind/Win32), never this crate's.
pub fn power_menu(can_switch_user: bool) -> Vec<PowerMenuItem> {
    let mut items = vec![
        PowerMenuItem {
            id: "lock",
            label: "Lock",
            requires_confirm: false,
            destructive: false,
        },
        PowerMenuItem {
            id: "sleep",
            label: "Sleep",
            requires_confirm: false,
            destructive: false,
        },
    ];
    if can_switch_user {
        items.push(PowerMenuItem {
            id: "switch-user",
            label: "Switch user",
            requires_confirm: false,
            destructive: false,
        });
    }
    items.extend([
        PowerMenuItem {
            id: "sign-out",
            label: "Sign out",
            requires_confirm: true,
            destructive: false,
        },
        PowerMenuItem {
            id: "restart",
            label: "Restart",
            requires_confirm: true,
            destructive: true,
        },
        PowerMenuItem {
            id: "shut-down",
            label: "Shut down",
            requires_confirm: true,
            destructive: true,
        },
    ]);
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Usage;

    #[test]
    fn groups_one_home_invariant_and_prune() {
        let mut layout = StartLayout::new();
        let work = layout.create_group("Work").unwrap();
        let play = layout.create_group("Play").unwrap();
        assert!(layout.create_group("work").is_err());
        layout.move_app("suite:files", Some(work)).unwrap();
        layout.move_app("suite:files", Some(play)).unwrap();
        assert_eq!(layout.group_of("suite:files"), Some(play));
        assert!(layout.groups[work].app_ids.is_empty());
        layout.move_app("suite:mail", Some(work)).unwrap();
        let pinned = vec!["suite:files".to_string(), "suite:notes".to_string()];
        assert_eq!(layout.ungrouped(&pinned), vec!["suite:notes"]);
        // mail no longer pinned: pruned, empty Work group dropped.
        assert!(layout.prune(&pinned) >= 1);
        assert_eq!(layout.groups.len(), 1);
        assert_eq!(layout.groups[0].name, "Play");
        let released = layout.delete_group(0).unwrap();
        assert_eq!(released, vec!["suite:files".to_string()]);
    }

    #[test]
    fn group_rename_reorder_and_serialize() {
        let mut layout = StartLayout::new();
        layout.create_group("A, one").unwrap();
        layout.create_group("B").unwrap();
        layout.move_app("suite:files", Some(0)).unwrap();
        layout.rename_group(1, "Bee").unwrap();
        assert!(layout.rename_group(1, "a, one").is_err());
        layout.move_group(1, 0).unwrap();
        assert_eq!(layout.groups[0].name, "Bee");
        assert!(layout.move_group(0, 9).is_err());
        let text = layout.serialize_lines();
        let parsed: Vec<PinGroup> = text.lines().filter_map(StartLayout::parse_line).collect();
        assert_eq!(parsed, layout.groups);
    }

    #[test]
    fn recommended_merges_apps_and_files() {
        let mut reg = Registry::with_suite();
        let some_id = reg.apps[0].id.clone();
        reg.usage.insert(
            some_id.clone(),
            Usage {
                launches: 10,
                last_launched_unix: 1_000,
            },
        );
        let files = vec![
            RecentFile {
                path: "/home/u/Documents/Report.pdf".into(),
                opened_unix: 2_000,
            },
            RecentFile {
                path: String::new(),
                opened_unix: 3_000,
            },
            RecentFile {
                path: "C:\\Users\\u\\Notes.txt".into(),
                opened_unix: 500,
            },
        ];
        let rec = recommended(&reg, &files, 10_000, 10, false);
        assert_eq!(rec.len(), 3);
        assert_eq!(rec[0].title, "Report.pdf");
        assert_eq!(rec[0].kind, RecommendedKind::File);
        assert!(rec
            .iter()
            .any(|r| r.id == some_id && r.kind == RecommendedKind::App));
        // Future timestamps clamp to now.
        let future = vec![RecentFile {
            path: "/x/y.txt".into(),
            opened_unix: 99_999,
        }];
        assert_eq!(
            recommended(&reg, &future, 10_000, 5, false)[0].at_unix,
            10_000
        );
    }

    #[test]
    fn letter_index_and_start_focus() {
        let names = ["#tag", "Alpha", "apple", "Beta", "Zoo"];
        assert_eq!(
            letter_index(&names),
            vec![('#', 0), ('A', 1), ('B', 3), ('Z', 4)]
        );
        let mut focus = StartFocus::new(6, 0, 20, 3);
        assert_eq!(focus.tab(true), StartSection::Pinned);
        // Recommended is empty: skipped.
        assert_eq!(focus.tab(true), StartSection::AllApps);
        assert_eq!(focus.tab(false), StartSection::Pinned);
        assert_eq!(focus.move_down(), 3);
        assert_eq!(focus.move_down(), 3);
        assert_eq!(focus.move_up(), 0);
        assert_eq!(focus.move_right(), 1);
    }

    #[test]
    fn power_menu_confirm_rules() {
        let menu = power_menu(true);
        assert_eq!(menu.len(), 6);
        assert!(
            menu.iter()
                .find(|i| i.id == "shut-down")
                .unwrap()
                .destructive
        );
        assert!(
            !menu
                .iter()
                .find(|i| i.id == "lock")
                .unwrap()
                .requires_confirm
        );
        assert_eq!(power_menu(false).len(), 5);
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_group_validation_and_recommended_dedupe() {
        let mut layout = StartLayout::new();
        assert!(layout.create_group("Work\u{202e}evil").is_err());
        let work = layout.create_group("Work").unwrap();
        assert!(layout
            .rename_group(work, &"x".repeat(MAX_GROUP_NAME_CHARS + 1))
            .is_err());
        assert!(layout.rename_group(work, "Bad\u{1b}[31m").is_err());
        assert!(layout.rename_group(work, "Bad\u{202e}name").is_err());
        assert_eq!(layout.groups[work].name, "Work");
        for bad_id in ["", "a,b", "a b", "a\u{202e}b"] {
            assert!(layout.move_app(bad_id, Some(work)).is_err(), "{bad_id:?}");
        }
        assert!(layout.groups[work].app_ids.is_empty());

        let reg = Registry::with_suite();
        let files = vec![
            RecentFile {
                path: "/docs/report.pdf".into(),
                opened_unix: 2_000,
            },
            RecentFile {
                path: "/docs/other.pdf".into(),
                opened_unix: 1_500,
            },
            RecentFile {
                path: "/docs/report.pdf".into(),
                opened_unix: 1_000,
            },
            RecentFile {
                path: "/docs/epoch.pdf".into(),
                opened_unix: 0,
            },
            RecentFile {
                path: "/docs/negative.pdf".into(),
                opened_unix: -5,
            },
        ];
        let rec = recommended(&reg, &files, 10_000, 10, false);
        assert_eq!(rec.len(), 2, "{rec:?}");
        assert_eq!(rec[0].id, "/docs/report.pdf");
        assert_eq!(rec[0].at_unix, 2_000);
    }
}

#[cfg(test)]
mod proof137_tests {
    use super::*;
    #[test]
    fn proof137_group_line_exact_escape_and_name() {
        assert!(
            StartLayout::parse_line("group\tWork").is_none(),
            "ids field required"
        );
        assert!(
            StartLayout::parse_line("group\tWork\ta,a").is_none(),
            "dup id"
        );
        assert!(StartLayout::parse_line("group\tWo%ZZrk\ta").is_none());
        assert!(
            StartLayout::parse_line("group\tWo%2crk\ta").is_none(),
            "lowercase escape"
        );
        assert!(
            StartLayout::parse_line("group\tWo,rk\ta").is_none(),
            "raw comma"
        );
        assert!(StartLayout::parse_line("group\t\u{a0}Work\ta").is_none());
        assert!(StartLayout::parse_line("group\tMy\u{a0}Work\ta").is_none());
        assert!(StartLayout::parse_line("group\t Work \ta").is_none());
        assert!(
            StartLayout::parse_line("group\tMy%2C Work%\ta,b").is_none(),
            "trailing bare %"
        );
        let ok = StartLayout::parse_line("group\tMy%2C Work\ta,b").unwrap();
        assert_eq!(ok.name, "My, Work");
        assert_eq!(ok.app_ids, vec!["a", "b"]);
        let mut layout = StartLayout::new();
        assert!(layout.create_group("\u{a0}Work").is_err());
        assert!(layout.create_group("My\u{a0}Work").is_err());
        assert!(layout.create_group(" Work ").is_ok());
    }
}
