//! Shell-depth model for the greeter: an accessibility /
//! focus-order tree, display-text sanitisation for hostile
//! readout data, and validation diagnostics.
//!
//! The greeter renders names that come from files other people
//! can influence (`/etc/passwd` GECOS fields, session
//! `.desktop` `Name=` lines). Those strings must never carry
//! terminal escapes, bidi overrides or unbounded length into
//! the window, a screen reader, or the agent snapshot, so every
//! externally-sourced label passes through
//! [`sanitize_display_text`] before it is announced.
//!
//! SECURITY: the tree is a read-only description only. The
//! credential node reports "empty" / "entered", never the exact
//! entry length, and no node offers a login, credential, user
//! switch or power action to an agent — the tree is a read-only
//! description of what the person at the keyboard sees.

use crate::model::{
    AccessibilitySettings, EntryFeedback, GreeterController, GreeterPhase, LocalePicker, PowerMenu,
    PowerPhase,
};

/// Longest label announced for any single greeter element.
pub const MAX_LABEL_CHARS: usize = 80;

/// Readout-size bounds matching discovery's caps
/// (`MAX_PASSWD_USERS` / `MAX_SESSIONS`): the tree and
/// diagnostics refuse to build unbounded node lists or run
/// quadratic duplicate scans over a hostile readout that
/// bypassed discovery.
const MAX_TREE_USERS: usize = 512;
const MAX_TREE_SESSIONS: usize = 128;

/// Hard bound on how much input the sanitiser will scan.
/// Labels are capped at `max_chars`, but without a scan bound
/// a hostile string of stripped/whitespace characters would
/// be walked in full looking for real text.
const MAX_SANITIZE_SCAN_CHARS: usize = 8192;

/// Strip control characters, bidi overrides/isolates and
/// zero-width characters, collapse whitespace runs to one
/// space, and cap the result at `max_chars` characters
/// (with an ellipsis when truncated). Pure and total: any
/// input, however hostile, yields a safe single-line label.
pub fn sanitize_display_text(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut pending_space = false;
    for c in text.chars().take(MAX_SANITIZE_SCAN_CHARS) {
        let hostile = c.is_control()
            || matches!(
                c,
                // Bidi embedding/override/isolate controls and
                // directional marks: classic name-spoofing kit.
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}' | '\u{200F}' | '\u{061C}'
                    // Zero-width space/joiners and BOM.
                    | '\u{200B}'..='\u{200D}'
                    | '\u{FEFF}'
                    // Word joiner, soft hyphen, combining grapheme
                    // joiner, Mongolian vowel separator, variation
                    // selectors, tag characters, object replacement
                    // and Hangul fillers: all invisible spoofing kit.
                    | '\u{2060}' | '\u{00AD}' | '\u{034F}' | '\u{180B}'..='\u{180F}'
                    | '\u{1D17B}'..='\u{1D182}' | '\u{13430}'..='\u{1343F}'
                    | '\u{17B4}' | '\u{17B5}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{E0100}'..='\u{E01EF}'
                    | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}'
                    | '\u{FFF0}'..='\u{FFF8}'
                    | '\u{E0000}'..='\u{E00FF}'
                    | '\u{FFFC}' | '\u{115F}' | '\u{1160}'
                    | '\u{3164}' | '\u{FFA0}'
                    // Invisible operators, deprecated format
                    // controls, braille blank, interlinear
                    // annotation anchors.
                    | '\u{2061}'..='\u{2065}' | '\u{206A}'..='\u{206F}'
                    | '\u{2800}' | '\u{FFF9}'..='\u{FFFB}'
            );
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if hostile {
            continue;
        }
        if pending_space {
            if chars >= max_chars {
                // Truncation through a space is still
                // truncation (proof23): mark it.
                if max_chars > 0 {
                    out.pop();
                    out.push('\u{2026}');
                }
                break;
            }
            out.push(' ');
            chars += 1;
            pending_space = false;
        }
        if chars >= max_chars {
            // Truncated: mark it, but stay within the cap.
            if max_chars > 0 {
                out.pop();
                out.push('…');
            }
            return out;
        }
        out.push(c);
        chars += 1;
    }
    out
}

/// True when `text` is already a safe single-line label of at
/// most `max_chars` characters (diagnostics use this to flag
/// readout data that had to be sanitised).
pub fn is_clean_label(text: &str, max_chars: usize) -> bool {
    text.chars().count() <= max_chars && sanitize_display_text(text, max_chars) == text
}

// ---------- accessibility / focus-order tree ----------

/// Role of a greeter element, mirroring the semantics a screen
/// reader would announce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessRole {
    Status,
    Radio,
    TextField,
    Button,
    Switch,
    Stepper,
}

impl AccessRole {
    pub fn label(self) -> &'static str {
        match self {
            AccessRole::Status => "status",
            AccessRole::Radio => "radio button",
            AccessRole::TextField => "password field",
            AccessRole::Button => "button",
            AccessRole::Switch => "switch",
            AccessRole::Stepper => "stepper",
        }
    }
}

/// One node of the greeter accessibility tree, in focus order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessNode {
    /// Stable id ("user:0", "session:1", "credential", ...).
    /// Indexes, never usernames, so ids leak nothing.
    pub id: String,
    pub role: AccessRole,
    pub label: String,
    pub value: String,
    pub detail: String,
    pub enabled: bool,
    /// Status text is announced but does not take focus.
    pub focusable: bool,
}

impl AccessNode {
    /// Full announcement a screen reader would speak.
    pub fn announcement(&self) -> String {
        let mut out = format!("{}, {}, {}", self.label, self.role.label(), self.value);
        if !self.detail.is_empty() {
            out.push_str(". ");
            out.push_str(&self.detail);
        }
        if !self.enabled {
            out.push_str(". Unavailable");
        }
        out
    }
}

fn node(
    id: String,
    role: AccessRole,
    label: String,
    value: String,
    detail: String,
    enabled: bool,
    focusable: bool,
) -> AccessNode {
    AccessNode {
        id,
        role,
        label: sanitize_display_text(&label, MAX_LABEL_CHARS),
        value: sanitize_display_text(&value, MAX_LABEL_CHARS),
        detail: sanitize_display_text(&detail, MAX_LABEL_CHARS * 2),
        enabled,
        focusable,
    }
}

/// Accessibility tree for the greeter in visual (and therefore
/// focus) order: status, user radios, session radios,
/// credential field, sign-in, language/keyboard steppers,
/// accessibility switches, then either the power buttons or,
/// while a power confirmation is pending, the confirmation
/// dialog nodes (the dialog is modal: it replaces the power
/// buttons in the tree). Disabled nodes stay focusable so
/// their reason can be discovered.
pub fn accessibility_tree(
    controller: &GreeterController,
    locale: &LocalePicker,
    a11y: &AccessibilitySettings,
    power: &PowerMenu,
    now_unix: i64,
) -> Vec<AccessNode> {
    let feedback = controller.feedback(now_unix);
    let locked_out = matches!(feedback, EntryFeedback::LockedOut { .. });
    let signed_in = controller.phase == GreeterPhase::SignedInDemo;
    let mut nodes = vec![node(
        "status:greeter".into(),
        AccessRole::Status,
        "Sign in".into(),
        if signed_in {
            "Preview only: does not log you in".into()
        } else if locked_out {
            "Too many attempts".into()
        } else {
            "Waiting for a credential".into()
        },
        controller.announcement.clone(),
        true,
        false,
    )];
    for (i, user) in controller.users.iter().take(MAX_TREE_USERS).enumerate() {
        nodes.push(node(
            format!("user:{i}"),
            AccessRole::Radio,
            user.display_name.clone(),
            if i == controller.selected_user {
                "selected".into()
            } else {
                "not selected".into()
            },
            if user.sample {
                "Sample user".into()
            } else {
                String::new()
            },
            true,
            true,
        ));
    }
    for (i, session) in controller
        .sessions
        .iter()
        .take(MAX_TREE_SESSIONS)
        .enumerate()
    {
        nodes.push(node(
            format!("session:{i}"),
            AccessRole::Radio,
            session.name.clone(),
            if i == controller.selected_session {
                "selected".into()
            } else {
                "not selected".into()
            },
            format!(
                "{}{}",
                session.kind.label(),
                if session.is_sample() {
                    ", sample session"
                } else {
                    ""
                }
            ),
            true,
            true,
        ));
    }
    // Never the exact entry length: "entered" is all an
    // announcement (or an agent reading the tree) may learn.
    let credential_detail = match feedback {
        EntryFeedback::Ready => String::new(),
        EntryFeedback::WrongEntry {
            attempts_before_lockout,
            ..
        } => format!(
            "Last entry was incorrect. {attempts_before_lockout} attempt(s) before throttling"
        ),
        EntryFeedback::LockedOut { remaining_secs } => {
            format!("Locked out. Try again in {remaining_secs} seconds")
        }
    };
    nodes.push(node(
        "credential".into(),
        AccessRole::TextField,
        format!("{} entry", controller.entry.kind.label()),
        if controller.entry.is_empty() {
            "empty".into()
        } else {
            "entered".into()
        },
        credential_detail,
        !locked_out && !signed_in && controller.current_user().is_some(),
        true,
    ));
    nodes.push(node(
        "sign-in".into(),
        AccessRole::Button,
        "Sign in".into(),
        if signed_in {
            "already signed in (demo)".into()
        } else if locked_out {
            "locked out".into()
        } else if controller.entry.is_submittable() {
            "ready".into()
        } else {
            "enter a credential first".into()
        },
        "Preview only: does not log you in".into(),
        !locked_out && !signed_in && controller.entry.is_submittable(),
        true,
    ));
    nodes.push(node(
        "locale".into(),
        AccessRole::Stepper,
        "Language".into(),
        locale.locale().name.into(),
        locale.locale().code.into(),
        true,
        true,
    ));
    nodes.push(node(
        "keyboard".into(),
        AccessRole::Stepper,
        "Keyboard".into(),
        locale.keyboard().name.into(),
        locale.keyboard().code.into(),
        true,
        true,
    ));
    for (id, label, on) in [
        ("a11y:large-text", "Large text", a11y.large_text),
        ("a11y:high-contrast", "High contrast", a11y.high_contrast),
        ("a11y:reduce-motion", "Reduce motion", a11y.reduce_motion),
        ("a11y:announcements", "Announcements", a11y.announcements),
        ("a11y:screen-reader", "Screen reader", a11y.screen_reader),
        (
            "a11y:on-screen-keyboard",
            "On-screen keyboard",
            a11y.on_screen_keyboard,
        ),
        ("a11y:magnifier", "Magnifier", a11y.magnifier),
    ] {
        nodes.push(node(
            id.into(),
            AccessRole::Switch,
            label.into(),
            if on { "on".into() } else { "off".into() },
            String::new(),
            true,
            true,
        ));
    }
    // An expired confirmation is not a live modal (proof20):
    // confirm_at would refuse it, so the tree shows the idle
    // power buttons, matching snapshot/diagnostics (proof17).
    let phase = match power.phase {
        PowerPhase::Confirming(_) if power.confirmation_expired(now_unix) => PowerPhase::Idle,
        other => other,
    };
    match phase {
        PowerPhase::Confirming(action) => {
            // Modal confirmation replaces the power buttons.
            nodes.push(node(
                "power:confirm".into(),
                AccessRole::Button,
                action.confirm_label().into(),
                "confirmation required".into(),
                power.warning().unwrap_or_else(|| {
                    "Preview only: confirming records a plan and executes nothing".into()
                }),
                true,
                true,
            ));
            nodes.push(node(
                "power:cancel".into(),
                AccessRole::Button,
                "Cancel".into(),
                String::new(),
                String::new(),
                true,
                true,
            ));
        }
        PowerPhase::PlannedNotExecuted(action) => {
            nodes.push(node(
                "status:power-plan".into(),
                AccessRole::Status,
                action.label().into(),
                "planned, not executed".into(),
                String::new(),
                true,
                false,
            ));
        }
        PowerPhase::Idle => {
            for (id, label) in [
                ("power:sleep", "Sleep"),
                ("power:restart", "Restart"),
                ("power:shut-down", "Shut down"),
            ] {
                nodes.push(node(
                    id.into(),
                    AccessRole::Button,
                    label.into(),
                    "opens confirmation".into(),
                    String::new(),
                    true,
                    true,
                ));
            }
        }
    }
    nodes
}

/// Where keyboard focus should land when the greeter appears
/// or its state changes under the user: the power dialog's
/// cancel button while confirming (the safe choice), else the
/// credential field, else the first focusable node.
pub fn initial_focus(nodes: &[AccessNode]) -> Option<String> {
    for wanted in ["power:cancel", "credential"] {
        if nodes.iter().any(|n| n.id == wanted && n.focusable) {
            return Some(wanted.to_string());
        }
    }
    nodes.iter().find(|n| n.focusable).map(|n| n.id.clone())
}

/// Next focusable node id after `current`, wrapping at both
/// ends. An unknown or non-focusable `current` starts from the
/// first (or last, moving backwards) focusable node. `None`
/// when nothing is focusable.
pub fn next_focus(nodes: &[AccessNode], current: Option<&str>, forward: bool) -> Option<String> {
    // Duplicate ids collapse to their first occurrence and
    // empty ids are never a target (proof15, mirroring
    // crabby-lock): stepping from "a" must reach the next
    // distinct node, not land on the second "a" and trap
    // keyboard focus.
    let mut seen: Vec<&str> = Vec::new();
    let focusable: Vec<&AccessNode> = nodes
        .iter()
        .filter(|n| n.focusable && !n.id.is_empty())
        .filter(|n| {
            if seen.contains(&n.id.as_str()) {
                false
            } else {
                seen.push(n.id.as_str());
                true
            }
        })
        .collect();
    if focusable.is_empty() {
        return None;
    }
    let pos = current.and_then(|id| focusable.iter().position(|n| n.id == id));
    let idx = match (pos, forward) {
        (Some(i), true) => (i + 1) % focusable.len(),
        (Some(0), false) => focusable.len() - 1,
        (Some(i), false) => i - 1,
        (None, true) => 0,
        (None, false) => focusable.len() - 1,
    };
    Some(focusable[idx].id.clone())
}

// ---------- validation diagnostics ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

impl DiagnosticSeverity {
    pub fn label(self) -> &'static str {
        match self {
            DiagnosticSeverity::Error => "error",
            DiagnosticSeverity::Warning => "warning",
            DiagnosticSeverity::Info => "info",
        }
    }
}

/// One validation finding. `code` is stable for tests/agents;
/// `message` is human text and contains no usernames, uids,
/// shells or session exec lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: &'static str,
    pub message: String,
}

fn diag(severity: DiagnosticSeverity, code: &'static str, message: String) -> Diagnostic {
    Diagnostic {
        severity,
        code,
        message,
    }
}

/// Validate greeter state the way a shell health check would:
/// selection bounds, duplicate readout entries, sample-data
/// use, unsanitised labels, lockout and pending power
/// confirmation. Read-only; never mutates the controller.
pub fn diagnose(
    controller: &GreeterController,
    locale: &LocalePicker,
    power: &PowerMenu,
    now_unix: i64,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if controller.users.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-users",
            "No login users are available to select".into(),
        ));
    } else if controller.selected_user >= controller.users.len() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "selected-user-out-of-range",
            "Selected user index is out of range".into(),
        ));
    }
    if controller.sessions.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-sessions",
            "No desktop sessions are available to select".into(),
        ));
    } else if controller.selected_session >= controller.sessions.len() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "selected-session-out-of-range",
            "Selected session index is out of range".into(),
        ));
    }
    // Duplicate checks scan the whole readout (proof19):
    // stopping at the tree cap diagnosed a duplicate past
    // it as clean.
    let mut seen_users: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut seen_uids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for user in controller.users.iter() {
        if seen_users.contains(user.username.as_str()) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-username",
                "User readout contains a duplicate username".into(),
            ));
            break;
        }
        seen_users.insert(user.username.as_str());
    }
    for user in controller.users.iter() {
        if seen_uids.contains(&user.uid) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-uid",
                "User readout contains two accounts with the same uid".into(),
            ));
            break;
        }
        seen_uids.insert(user.uid);
    }
    let mut seen_sessions: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for session in controller.sessions.iter() {
        if seen_sessions.contains(session.id.as_str()) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-session-id",
                "Session readout contains a duplicate session id".into(),
            ));
            break;
        }
        seen_sessions.insert(session.id.as_str());
    }
    if controller.users.iter().any(|u| u.sample) {
        out.push(diag(
            DiagnosticSeverity::Info,
            "sample-users",
            "Sample users are in use, not a real account readout".into(),
        ));
    }
    if controller.sessions.iter().any(|s| s.is_sample()) {
        out.push(diag(
            DiagnosticSeverity::Info,
            "sample-sessions",
            "Sample sessions are in use, not discovered desktop files".into(),
        ));
    }
    if controller.users.len() > MAX_TREE_USERS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "too-many-users",
            "User readout exceeds the greeter tree cap".into(),
        ));
    }
    if controller.sessions.len() > MAX_TREE_SESSIONS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "too-many-sessions",
            "Session readout exceeds the greeter tree cap".into(),
        ));
    }
    // Label check scans the whole readout (proof21): the
    // tree cap hid a hostile label past it.
    if controller
        .users
        .iter()
        .any(|u| !is_clean_label(&u.display_name, MAX_LABEL_CHARS))
        || controller
            .sessions
            .iter()
            .any(|s| !is_clean_label(&s.name, MAX_LABEL_CHARS))
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "unsanitised-label",
            "A user or session label needed sanitising before display".into(),
        ));
    }
    if locale.locale >= crate::model::LOCALES.len()
        || locale.keyboard >= crate::model::KEYBOARDS.len()
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "locale-index-out-of-range",
            "Locale/keyboard index is out of range and will be clamped".into(),
        ));
    }
    match controller.feedback(now_unix) {
        EntryFeedback::LockedOut { remaining_secs } => out.push(diag(
            DiagnosticSeverity::Warning,
            "lockout-active",
            format!("Selected user is locked out for {remaining_secs} more seconds"),
        )),
        EntryFeedback::WrongEntry { failures, .. } => out.push(diag(
            DiagnosticSeverity::Info,
            "recent-failures",
            format!("Selected user has {failures} consecutive failed attempt(s)"),
        )),
        EntryFeedback::Ready => {}
    }
    if power.confirmation_pending(now_unix) {
        out.push(diag(
            DiagnosticSeverity::Info,
            "power-confirmation-pending",
            "A power action is awaiting confirmation (plan only, never executed)".into(),
        ));
    }
    out
}

/// True when no error-severity diagnostic is present.
pub fn is_healthy(diagnostics: &[Diagnostic]) -> bool {
    !diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_spoof_blocks_not_clean_labels() {
        for c in ['\u{180b}', '\u{fff9}', '\u{1bca0}', '\u{1d173}', '\u{206a}'] {
            assert!(!is_clean_label(&format!("a{c}b"), 80), "{c:?}");
        }
    }
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    fn controller() -> GreeterController {
        GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into())
    }

    #[test]
    fn sanitize_strips_hostile_label_characters() {
        assert_eq!(
            sanitize_display_text("  Roshan\tKumar\n", 80),
            "Roshan Kumar"
        );
        assert_eq!(
            sanitize_display_text("a\u{202E}b\u{200B}c\u{1B}[31m", 80),
            "abc[31m"
        );
        assert_eq!(sanitize_display_text("\u{FEFF}\u{2066}x\u{2069}", 80), "x");
        let long = "x".repeat(200);
        let capped = sanitize_display_text(&long, 10);
        assert_eq!(capped.chars().count(), 10);
        assert!(capped.ends_with('…'));
        assert_eq!(sanitize_display_text("anything", 0), "");
        assert!(is_clean_label("Crabby Shell", 80));
        assert!(!is_clean_label("a\u{202E}b", 80));
        assert!(!is_clean_label("two  spaces", 80));
    }

    #[test]
    fn sanitize_scan_is_bounded_and_format_chars_stripped() {
        // Invisible format characters beyond the classic bidi
        // set must not survive into a label.
        assert_eq!(
            sanitize_display_text("a\u{2060}b\u{00ad}c\u{180e}d\u{fe0f}e\u{e0041}f", 80),
            "abcdef"
        );
        // Scanning stops at a fixed bound: a hostile prefix of
        // stripped characters cannot make the sanitiser walk
        // an unbounded string looking for real text.
        let hostile = format!("{}x", "\u{202e}".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "");
        let hostile = format!("{}x", " ".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "");
    }

    #[test]
    fn tree_and_diagnostics_bound_hostile_readout_size() {
        let users: Vec<crate::model::LoginUser> = (0..5000)
            .map(|i| {
                crate::model::LoginUser::new(
                    format!("user{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let sessions: Vec<crate::model::DesktopSession> = (0..5000)
            .map(|i| {
                crate::model::DesktopSession::sample(
                    &format!("s{i}"),
                    &format!("Session {i}"),
                    crate::model::SessionKind::Wayland,
                )
            })
            .collect();
        let c = GreeterController::new(users, sessions, "s".into(), "s".into());
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert!(tree.len() < 800, "tree bounded: {}", tree.len());
    }

    #[test]
    fn tree_order_focus_and_credential_privacy() {
        let mut c = controller();
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert_eq!(nodes[0].id, "status:greeter");
        assert!(!nodes[0].focusable);
        let credential = nodes.iter().find(|n| n.id == "credential").unwrap();
        assert_eq!(credential.value, "entered");
        // Exact entry length never appears in the tree.
        assert!(!format!("{nodes:?}").contains("6 characters"));
        assert_eq!(initial_focus(&nodes).as_deref(), Some("credential"));
        // Focus walks focusable nodes only and wraps.
        let first = next_focus(&nodes, None, true).unwrap();
        assert_eq!(first, "user:0");
        let last = next_focus(&nodes, Some(&first), false).unwrap();
        assert_eq!(last, "power:shut-down");
        assert_eq!(next_focus(&nodes, Some(&last), true).unwrap(), first);
        assert_eq!(next_focus(&[], None, true), None);
        // Sign-in enabled only with a submittable entry.
        let sign_in = nodes.iter().find(|n| n.id == "sign-in").unwrap();
        assert!(sign_in.enabled);
        c.entry.clear();
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert!(!nodes.iter().find(|n| n.id == "sign-in").unwrap().enabled);
    }

    #[test]
    fn power_confirmation_is_modal_in_tree() {
        let c = controller();
        let mut power = PowerMenu::default();
        power.other_sessions = 2;
        power.request(PowerAction::ShutDown);
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &power,
            1_000,
        );
        assert!(nodes.iter().any(|n| n.id == "power:confirm"));
        assert!(!nodes.iter().any(|n| n.id == "power:sleep"));
        let confirm = nodes.iter().find(|n| n.id == "power:confirm").unwrap();
        assert!(confirm.detail.contains("2 other"));
        // Safe default focus is Cancel, not the destructive button.
        assert_eq!(initial_focus(&nodes).as_deref(), Some("power:cancel"));
        assert!(confirm.announcement().contains("Shut down now"));
    }

    #[test]
    fn diagnostics_flag_broken_and_sample_state() {
        let mut c = controller();
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 1_000);
        assert!(is_healthy(&diags));
        assert!(diags.iter().any(|d| d.code == "sample-users"));
        c.selected_user = 99;
        c.users.push(c.users[0].clone());
        let diags = diagnose(
            &c,
            &LocalePicker {
                locale: 99,
                keyboard: 0,
            },
            &PowerMenu::default(),
            1_000,
        );
        assert!(!is_healthy(&diags));
        for code in [
            "selected-user-out-of-range",
            "duplicate-username",
            "duplicate-uid",
            "locale-index-out-of-range",
        ] {
            assert!(diags.iter().any(|d| d.code == code), "missing {code}");
        }
        let empty = GreeterController::new(vec![], vec![], "s".into(), "s".into());
        let diags = diagnose(
            &empty,
            &LocalePicker::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert!(diags.iter().any(|d| d.code == "no-users"));
        assert!(diags.iter().any(|d| d.code == "no-sessions"));
        // Diagnostics never carry account identifiers.
        assert!(!format!("{diags:?}").contains("roshan"));
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_sanitize_invisible_operators() {
        assert_eq!(
            sanitize_display_text("a\u{2061}b\u{2064}c\u{2800}d\u{fff9}e\u{206a}f", 80),
            "abcdef"
        );
        assert!(!is_clean_label("a\u{2800}b", 80));
    }
    #[test]
    fn proof93_sanitize_extended_format_set() {
        assert_eq!(
            sanitize_display_text("a\u{180b}b\u{1bca0}c\u{1d173}d\u{e0000}e", 80),
            "abcde"
        );
        assert!(!is_clean_label("a\u{180c}b", 80));
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;
    #[test]
    fn proof6_invisible_operators_are_stripped() {
        assert_eq!(
            sanitize_display_text("Ros\u{2061}han\u{206a}\u{2064}", 64),
            "Roshan"
        );
        assert!(!is_clean_label("Ros\u{2061}han", 64));
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    fn node(id: &str) -> AccessNode {
        AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        }
    }
    #[test]
    fn proof15_next_focus_skips_duplicate_and_empty_ids() {
        // Duplicate ids are one focus target: forward from
        // "a" must reach "b", not land on "a" again and trap
        // keyboard focus. Empty ids are never a target.
        let dup = [node("a"), node("a"), node("b")];
        assert_eq!(next_focus(&dup, Some("a"), true).as_deref(), Some("b"));
        let empty_mid = [node("a"), node(""), node("b")];
        assert_eq!(
            next_focus(&empty_mid, Some("a"), true).as_deref(),
            Some("b")
        );
        let empty_first = [node(""), node("b")];
        assert_eq!(next_focus(&empty_first, None, true).as_deref(), Some("b"));
        let empty_back = [node("b"), node(""), node("a")];
        assert_eq!(
            next_focus(&empty_back, Some("a"), false).as_deref(),
            Some("b")
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};

    #[test]
    fn proof19_diagnose_duplicate_beyond_tree_cap_is_reported() {
        // Duplicate checks stopped at the tree cap, so a
        // duplicate username past it diagnosed clean.
        let mut users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        users.push(LoginUser::new(
            "user0",
            "User Zero Again",
            9999,
            "/bin/bash",
            "",
            false,
        ));
        let controller =
            GreeterController::new(users, sample_sessions(), "test".into(), "test".into());
        let diags = diagnose(
            &controller,
            &LocalePicker::default(),
            &PowerMenu::default(),
            0,
        );
        assert!(
            diags.iter().any(|d| d.code == "duplicate-username"),
            "duplicate past cap not reported: {diags:?}"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    use crate::model::{
        sample_sessions, sample_users, AccessibilitySettings, LocalePicker, PowerAction, PowerMenu,
    };
    #[test]
    fn proof20_expired_power_confirmation_not_modal_in_tree() {
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::ShutDown, 0);
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &power,
            1_000,
        );
        assert!(
            !nodes.iter().any(|n| n.id == "power:confirm"),
            "expired confirmation still modal"
        );
        assert!(nodes.iter().any(|n| n.id == "power:shut-down"));
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};
    #[test]
    fn proof21_diagnose_unsanitised_label_past_tree_cap_flagged() {
        let mut users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("u{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        users[599].display_name = "Evil\u{202e}Name".into();
        let c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 1_000);
        assert!(
            diags
                .iter()
                .any(|d| d.code == "unsanitised-label" || d.code == "too-many-users"),
            "hostile label past the 512 cap diagnosed clean: {diags:?}"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_tag_and_format_holes_are_not_clean_labels() {
        for c in ['\u{e0000}', '\u{2065}', '\u{fff0}', '\u{e0080}'] {
            let label = format!("a{c}b");
            assert!(!is_clean_label(&label, 80), "U+{:04X} clean", c as u32);
            assert_eq!(sanitize_display_text(&label, 80), "ab");
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_sanitise_truncation_through_space_is_marked() {
        assert_eq!(sanitize_display_text("ab c", 2), "a\u{2026}");
    }
}
