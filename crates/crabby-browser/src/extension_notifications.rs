//! `chrome.notifications` backing model: notifications an
//! extension may create/update/clear/list through
//! `notifications.create` / `update` / `clear` / `getAll` /
//! `getPermissionLevel`, with `onClosed` / `onClicked` /
//! `onButtonClicked` / `onPermissionLevelChanged` /
//! `onShowSettings` planning for the shell.
//!
//! Semantics modeled on Chrome's notifications API:
//! - Four template types (`basic`, `image`, `list`,
//!   `progress`). Create requires `type`, `iconUrl`, `title`,
//!   and `message`; `image` also requires `imageUrl`, `list`
//!   a non-empty `items`, and `progress` a `progress` value
//!   in 0..=100. Template fields on the wrong type refuse
//!   whole instead of being silently dropped.
//! - Isolated per extension: one extension cannot see,
//!   update, clear, or receive events for another's, even
//!   with a colliding ID. Creating with an existing ID
//!   replaces it (Chrome's rule) and plans `onClosed` with
//!   `byUser: false`. An omitted/empty ID gets a generated
//!   ID that cannot collide with a live user-chosen ID.
//! - `update` merges and validates the merged whole; the
//!   template type cannot change. Updating/clearing a
//!   missing ID reports `false`, as Chrome's callbacks do.
//! - Image URLs accept only what Chrome accepts: a path
//!   relative to the extension root, a `data:image/...`
//!   URL, or a `chrome-extension://` URL for the caller's
//!   own extension. Remote, `file:`, `javascript:`, and
//!   path-escaping URLs refuse by name; nothing fetches.
//! - Permission level is a per-extension shell decision
//!   (`granted` by default). When `denied`, existing
//!   notifications clear (`onClosed`, `byUser: false`) and
//!   later creates return their ID but store/show nothing.
//! - Text refuses control and bidi-override spoofing
//!   characters; caps are labeled subset limits.
//! - Persistence is bounded and re-validated whole on load.
//!
//! Honest scope: decision/model layer. The API host owns
//! the store for the shell to render (OS notification
//! center, click/button/close feeds, permission setting);
//! that wiring, and executing extension code, remain owed.

use std::collections::BTreeMap;

use crate::extension_package::is_valid_extension_id;

/// Live notifications per extension (labeled subset cap).
pub const MAX_NOTIFICATIONS_PER_EXTENSION: usize = 100;
/// Live notifications across all extensions (labeled cap).
pub const MAX_NOTIFICATIONS_TOTAL: usize = 1_000;
/// Longest notification ID, in characters (labeled cap).
pub const MAX_NOTIFICATION_ID_CHARS: usize = 512;
/// Longest title / context message, in characters.
pub const MAX_NOTIFICATION_TITLE_CHARS: usize = 512;
/// Longest message body, in characters (labeled cap).
pub const MAX_NOTIFICATION_MESSAGE_CHARS: usize = 4_096;
/// Buttons per notification: Chrome shows at most two.
pub const MAX_NOTIFICATION_BUTTONS: usize = 2;
/// Items in a list notification (Chrome displays <= five).
pub const MAX_NOTIFICATION_ITEMS: usize = 5;
/// Longest image URL (a bounded `data:` URL fits).
pub const MAX_NOTIFICATION_URL_CHARS: usize = 262_144;
/// Persisted notification state size cap.
pub const MAX_NOTIFICATION_STATE_BYTES: usize = 4 * 1024 * 1024;
const MAX_EVENT_TIME_MS: u64 = 253_402_300_799_999;

/// Chrome's `TemplateType`, in Chrome's spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotificationTemplate {
    Basic,
    Image,
    List,
    Progress,
}

impl NotificationTemplate {
    pub fn label(self) -> &'static str {
        match self {
            NotificationTemplate::Basic => "basic",
            NotificationTemplate::Image => "image",
            NotificationTemplate::List => "list",
            NotificationTemplate::Progress => "progress",
        }
    }
    pub fn parse(label: &str) -> Option<NotificationTemplate> {
        Some(match label {
            "basic" => NotificationTemplate::Basic,
            "image" => NotificationTemplate::Image,
            "list" => NotificationTemplate::List,
            "progress" => NotificationTemplate::Progress,
            _ => return None,
        })
    }
}

/// Chrome's `PermissionLevel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotificationPermissionLevel {
    Granted,
    Denied,
}

impl NotificationPermissionLevel {
    pub fn label(self) -> &'static str {
        match self {
            NotificationPermissionLevel::Granted => "granted",
            NotificationPermissionLevel::Denied => "denied",
        }
    }
    pub fn parse(label: &str) -> Option<NotificationPermissionLevel> {
        Some(match label {
            "granted" => NotificationPermissionLevel::Granted,
            "denied" => NotificationPermissionLevel::Denied,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationButton {
    pub title: String,
    pub icon_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationItem {
    pub title: String,
    pub message: String,
}

/// Create/update input; create enforces Chrome's required
/// set, update merges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationOptions {
    pub template: Option<NotificationTemplate>,
    pub icon_url: Option<String>,
    pub app_icon_mask_url: Option<String>,
    pub title: Option<String>,
    pub message: Option<String>,
    pub context_message: Option<String>,
    pub priority: Option<i8>,
    pub event_time_ms: Option<u64>,
    pub buttons: Option<Vec<NotificationButton>>,
    pub image_url: Option<String>,
    pub items: Option<Vec<NotificationItem>>,
    pub progress: Option<u8>,
    pub require_interaction: Option<bool>,
    pub silent: Option<bool>,
}

/// A stored notification with defaults resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtNotification {
    pub extension_id: String,
    pub id: String,
    pub template: NotificationTemplate,
    pub icon_url: String,
    pub app_icon_mask_url: Option<String>,
    pub title: String,
    pub message: String,
    pub context_message: Option<String>,
    pub priority: i8,
    pub event_time_ms: Option<u64>,
    pub buttons: Vec<NotificationButton>,
    pub image_url: Option<String>,
    pub items: Vec<NotificationItem>,
    pub progress: Option<u8>,
    pub require_interaction: bool,
    pub silent: bool,
    pub created_ms: u64,
    pub updated_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationCreateOutcome {
    pub id: String,
    pub replaced: bool,
    pub suppressed: bool,
}

/// A shell-fed event, planned to the owning extension only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotificationEvent {
    Closed { id: String, by_user: bool },
    Clicked { id: String },
    ButtonClicked { id: String, button_index: usize },
    PermissionLevelChanged { level: NotificationPermissionLevel },
    ShowSettings,
}

impl NotificationEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            NotificationEvent::Closed { .. } => "notifications.onClosed",
            NotificationEvent::Clicked { .. } => "notifications.onClicked",
            NotificationEvent::ButtonClicked { .. } => "notifications.onButtonClicked",
            NotificationEvent::PermissionLevelChanged { .. } => {
                "notifications.onPermissionLevelChanged"
            }
            NotificationEvent::ShowSettings => "notifications.onShowSettings",
        }
    }
}

fn check_text(
    value: &str,
    what: &str,
    max_chars: usize,
    allow_newline: bool,
) -> Result<(), String> {
    if value.chars().count() > max_chars {
        return Err(format!("{what} exceeds the {max_chars}-character cap"));
    }
    for ch in value.chars() {
        let spoofing = matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}');
        if spoofing || (ch.is_control() && !(allow_newline && (ch == '\n' || ch == '\t'))) {
            return Err(format!("{what} contains a refused control character"));
        }
    }
    Ok(())
}

fn check_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("notification ID must not be empty".into());
    }
    check_text(id, "notification ID", MAX_NOTIFICATION_ID_CHARS, false)
}

fn check_relative_path(path: &str, what: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err(format!("{what} path must not be empty"));
    }
    for segment in path.split('/') {
        if segment == ".." || segment == "." || segment.is_empty() {
            return Err(format!("{what} path escapes or is not normalized"));
        }
    }
    Ok(())
}

fn check_image_url(extension_id: &str, url: &str, what: &str) -> Result<(), String> {
    if url.is_empty() || url.chars().count() > MAX_NOTIFICATION_URL_CHARS {
        return Err(format!("{what} is empty or past the URL cap"));
    }
    if url
        .chars()
        .any(|ch| ch.is_control() || ch == ' ' || ch == '\\')
    {
        return Err(format!("{what} contains a refused character"));
    }
    if let Some(rest) = url.strip_prefix("data:") {
        let (mime, payload) = rest
            .split_once(',')
            .ok_or_else(|| format!("{what} data URL has no payload"))?;
        if !mime.starts_with("image/") || payload.is_empty() {
            return Err(format!("{what} must be a data:image URL with a payload"));
        }
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("chrome-extension://") {
        let (owner, path) = rest
            .split_once('/')
            .ok_or_else(|| format!("{what} chrome-extension URL has no path"))?;
        if owner != extension_id {
            return Err(format!(
                "{what} names another extension; only the caller's own resources may be shown"
            ));
        }
        return check_relative_path(path, what);
    }
    if url.contains("://") || url.starts_with("//") || url.contains(':') {
        return Err(format!(
            "{what} must be relative to the extension root, a data:image URL, or the extension's own chrome-extension URL"
        ));
    }
    check_relative_path(url.trim_start_matches('/'), what)
}

fn validate_resolved(n: &ExtNotification) -> Result<(), String> {
    if !is_valid_extension_id(&n.extension_id) {
        return Err(format!(
            "\"{}\" is not a valid extension ID",
            n.extension_id
        ));
    }
    check_id(&n.id)?;
    check_image_url(&n.extension_id, &n.icon_url, "iconUrl")?;
    if let Some(mask) = &n.app_icon_mask_url {
        check_image_url(&n.extension_id, mask, "appIconMaskUrl")?;
    }
    if n.title.trim().is_empty() {
        return Err("title must not be empty".into());
    }
    check_text(&n.title, "title", MAX_NOTIFICATION_TITLE_CHARS, false)?;
    check_text(&n.message, "message", MAX_NOTIFICATION_MESSAGE_CHARS, true)?;
    if let Some(context) = &n.context_message {
        check_text(
            context,
            "contextMessage",
            MAX_NOTIFICATION_TITLE_CHARS,
            false,
        )?;
    }
    if !(-2..=2).contains(&n.priority) {
        return Err("priority must be between -2 and 2".into());
    }
    if let Some(event_time) = n.event_time_ms {
        if event_time > MAX_EVENT_TIME_MS {
            return Err("eventTime is outside the accepted time range".into());
        }
    }
    if n.buttons.len() > MAX_NOTIFICATION_BUTTONS {
        return Err(format!(
            "buttons exceeds Chrome's {MAX_NOTIFICATION_BUTTONS}-button limit"
        ));
    }
    for button in &n.buttons {
        if button.title.trim().is_empty() {
            return Err("button title must not be empty".into());
        }
        check_text(
            &button.title,
            "button title",
            MAX_NOTIFICATION_TITLE_CHARS,
            false,
        )?;
        if let Some(icon) = &button.icon_url {
            check_image_url(&n.extension_id, icon, "button iconUrl")?;
        }
    }
    match n.template {
        NotificationTemplate::Image => {
            let image = n
                .image_url
                .as_deref()
                .ok_or_else(|| "image notifications require imageUrl".to_string())?;
            check_image_url(&n.extension_id, image, "imageUrl")?;
        }
        _ if n.image_url.is_some() => {
            return Err("imageUrl is only valid for image notifications".into());
        }
        _ => {}
    }
    match n.template {
        NotificationTemplate::List => {
            if n.items.is_empty() {
                return Err("list notifications require a non-empty items array".into());
            }
        }
        _ if !n.items.is_empty() => {
            return Err("items is only valid for list notifications".into());
        }
        _ => {}
    }
    if n.items.len() > MAX_NOTIFICATION_ITEMS {
        return Err(format!(
            "items exceeds the {MAX_NOTIFICATION_ITEMS}-item cap"
        ));
    }
    for item in &n.items {
        check_text(
            &item.title,
            "item title",
            MAX_NOTIFICATION_TITLE_CHARS,
            false,
        )?;
        check_text(
            &item.message,
            "item message",
            MAX_NOTIFICATION_MESSAGE_CHARS,
            true,
        )?;
    }
    match n.template {
        NotificationTemplate::Progress => {
            let progress = n
                .progress
                .ok_or_else(|| "progress notifications require progress".to_string())?;
            if progress > 100 {
                return Err("progress must be between 0 and 100".into());
            }
        }
        _ if n.progress.is_some() => {
            return Err("progress is only valid for progress notifications".into());
        }
        _ => {}
    }
    Ok(())
}

/// Live notifications keyed by (extension, ID), plus
/// per-extension permission levels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtensionNotifications {
    live: BTreeMap<(String, String), ExtNotification>,
    permission: BTreeMap<String, NotificationPermissionLevel>,
    next_generated: u64,
}

impl ExtensionNotifications {
    pub fn new() -> ExtensionNotifications {
        ExtensionNotifications {
            live: BTreeMap::new(),
            permission: BTreeMap::new(),
            next_generated: 1,
        }
    }
    pub fn count_for(&self, extension_id: &str) -> usize {
        self.live
            .keys()
            .filter(|(id, _)| id == extension_id)
            .count()
    }
    pub fn total(&self) -> usize {
        self.live.len()
    }
    pub fn get(&self, extension_id: &str, id: &str) -> Option<&ExtNotification> {
        self.live.get(&(extension_id.to_string(), id.to_string()))
    }
    pub fn get_all(&self, extension_id: &str) -> Vec<&ExtNotification> {
        self.live
            .values()
            .filter(|n| n.extension_id == extension_id)
            .collect()
    }
    pub fn permission_level(&self, extension_id: &str) -> NotificationPermissionLevel {
        self.permission
            .get(extension_id)
            .copied()
            .unwrap_or(NotificationPermissionLevel::Granted)
    }

    fn generate_id(&mut self, extension_id: &str) -> String {
        loop {
            let candidate = format!("crabby-generated-{}", self.next_generated);
            self.next_generated = self.next_generated.saturating_add(1).max(1);
            if !self
                .live
                .contains_key(&(extension_id.to_string(), candidate.clone()))
            {
                return candidate;
            }
        }
    }

    /// Validation runs whole before anything is stored or
    /// replaced, so a refused create never destroys the
    /// notification it would have replaced.
    pub fn create(
        &mut self,
        extension_id: &str,
        id: Option<&str>,
        options: &NotificationOptions,
        now_ms: u64,
    ) -> Result<NotificationCreateOutcome, String> {
        if !is_valid_extension_id(extension_id) {
            return Err(format!("\"{extension_id}\" is not a valid extension ID"));
        }
        let requested_id = match id {
            Some(id) if !id.is_empty() => {
                check_id(id)?;
                Some(id.to_string())
            }
            _ => None,
        };
        let mut notification = ExtNotification {
            extension_id: extension_id.to_string(),
            id: requested_id.clone().unwrap_or_else(|| "pending".into()),
            template: options
                .template
                .ok_or_else(|| "type is required".to_string())?,
            icon_url: options
                .icon_url
                .clone()
                .ok_or_else(|| "iconUrl is required".to_string())?,
            app_icon_mask_url: options.app_icon_mask_url.clone(),
            title: options
                .title
                .clone()
                .ok_or_else(|| "title is required".to_string())?,
            message: options
                .message
                .clone()
                .ok_or_else(|| "message is required".to_string())?,
            context_message: options.context_message.clone(),
            priority: options.priority.unwrap_or(0),
            event_time_ms: options.event_time_ms,
            buttons: options.buttons.clone().unwrap_or_default(),
            image_url: options.image_url.clone(),
            items: options.items.clone().unwrap_or_default(),
            progress: options.progress,
            require_interaction: options.require_interaction.unwrap_or(false),
            silent: options.silent.unwrap_or(false),
            created_ms: now_ms,
            updated_ms: now_ms,
        };
        validate_resolved(&notification)?;
        if self.permission_level(extension_id) == NotificationPermissionLevel::Denied {
            let id = match requested_id {
                Some(id) => id,
                None => self.generate_id(extension_id),
            };
            return Ok(NotificationCreateOutcome {
                id,
                replaced: false,
                suppressed: true,
            });
        }
        let id = match requested_id {
            Some(id) => id,
            None => self.generate_id(extension_id),
        };
        let key = (extension_id.to_string(), id.clone());
        let replaced = self.live.contains_key(&key);
        if !replaced {
            if self.count_for(extension_id) >= MAX_NOTIFICATIONS_PER_EXTENSION {
                return Err(format!(
                    "notification cap exceeded ({MAX_NOTIFICATIONS_PER_EXTENSION} per extension)"
                ));
            }
            if self.live.len() >= MAX_NOTIFICATIONS_TOTAL {
                return Err(format!(
                    "notification cap exceeded ({MAX_NOTIFICATIONS_TOTAL} total)"
                ));
            }
        }
        notification.id = id.clone();
        self.live.insert(key, notification);
        Ok(NotificationCreateOutcome {
            id,
            replaced,
            suppressed: false,
        })
    }

    pub fn update(
        &mut self,
        extension_id: &str,
        id: &str,
        options: &NotificationOptions,
        now_ms: u64,
    ) -> Result<bool, String> {
        check_id(id)?;
        let key = (extension_id.to_string(), id.to_string());
        let Some(existing) = self.live.get(&key).cloned() else {
            return Ok(false);
        };
        if let Some(template) = options.template {
            if template != existing.template {
                return Err("a notification's type cannot change on update".into());
            }
        }
        let mut merged = existing;
        if let Some(value) = &options.icon_url {
            merged.icon_url = value.clone();
        }
        if options.app_icon_mask_url.is_some() {
            merged.app_icon_mask_url = options.app_icon_mask_url.clone();
        }
        if let Some(value) = &options.title {
            merged.title = value.clone();
        }
        if let Some(value) = &options.message {
            merged.message = value.clone();
        }
        if options.context_message.is_some() {
            merged.context_message = options.context_message.clone();
        }
        if let Some(value) = options.priority {
            merged.priority = value;
        }
        if options.event_time_ms.is_some() {
            merged.event_time_ms = options.event_time_ms;
        }
        if let Some(value) = &options.buttons {
            merged.buttons = value.clone();
        }
        if options.image_url.is_some() {
            merged.image_url = options.image_url.clone();
        }
        if let Some(value) = &options.items {
            merged.items = value.clone();
        }
        if options.progress.is_some() {
            merged.progress = options.progress;
        }
        if let Some(value) = options.require_interaction {
            merged.require_interaction = value;
        }
        if let Some(value) = options.silent {
            merged.silent = value;
        }
        merged.updated_ms = now_ms;
        validate_resolved(&merged)?;
        self.live.insert(key, merged);
        Ok(true)
    }

    pub fn clear(&mut self, extension_id: &str, id: &str) -> Result<bool, String> {
        check_id(id)?;
        Ok(self
            .live
            .remove(&(extension_id.to_string(), id.to_string()))
            .is_some())
    }

    /// Shell feed: body click. Does not remove it.
    pub fn click(&self, extension_id: &str, id: &str) -> Option<NotificationEvent> {
        self.get(extension_id, id)
            .map(|_| NotificationEvent::Clicked { id: id.to_string() })
    }

    pub fn button_click(
        &self,
        extension_id: &str,
        id: &str,
        button_index: usize,
    ) -> Result<Option<NotificationEvent>, String> {
        let Some(notification) = self.get(extension_id, id) else {
            return Ok(None);
        };
        if button_index >= notification.buttons.len() {
            return Err(format!(
                "notification \"{id}\" has no button {button_index}"
            ));
        }
        Ok(Some(NotificationEvent::ButtonClicked {
            id: id.to_string(),
            button_index,
        }))
    }

    pub fn close(
        &mut self,
        extension_id: &str,
        id: &str,
        by_user: bool,
    ) -> Option<NotificationEvent> {
        self.live
            .remove(&(extension_id.to_string(), id.to_string()))
            .map(|_| NotificationEvent::Closed {
                id: id.to_string(),
                by_user,
            })
    }

    /// Denying clears live notifications; events are the
    /// `onClosed` records plus the level change.
    pub fn set_permission_level(
        &mut self,
        extension_id: &str,
        level: NotificationPermissionLevel,
    ) -> Vec<NotificationEvent> {
        if self.permission_level(extension_id) == level {
            return Vec::new();
        }
        let mut events = Vec::new();
        if level == NotificationPermissionLevel::Denied {
            let ids: Vec<String> = self
                .live
                .keys()
                .filter(|(id, _)| id == extension_id)
                .map(|(_, id)| id.clone())
                .collect();
            for id in ids {
                self.live.remove(&(extension_id.to_string(), id.clone()));
                events.push(NotificationEvent::Closed { id, by_user: false });
            }
        }
        self.permission.insert(extension_id.to_string(), level);
        events.push(NotificationEvent::PermissionLevelChanged { level });
        events
    }

    pub fn forget_extension(&mut self, extension_id: &str) {
        self.live.retain(|(id, _), _| id != extension_id);
        self.permission.remove(extension_id);
    }

    pub fn save_state(&self) -> String {
        let mut out = String::from("CRABBY-NOTIFICATIONS 1\n");
        let field = |out: &mut String, value: &str| {
            out.push_str(&value.len().to_string());
            out.push('\n');
            out.push_str(value);
            out.push('\n');
        };
        field(&mut out, &self.next_generated.to_string());
        field(&mut out, &self.permission.len().to_string());
        for (extension_id, level) in &self.permission {
            field(&mut out, extension_id);
            field(&mut out, level.label());
        }
        field(&mut out, &self.live.len().to_string());
        for n in self.live.values() {
            field(&mut out, &n.extension_id);
            field(&mut out, &n.id);
            field(&mut out, n.template.label());
            field(&mut out, &n.icon_url);
            field(&mut out, n.app_icon_mask_url.as_deref().unwrap_or_default());
            field(&mut out, &n.title);
            field(&mut out, &n.message);
            field(&mut out, n.context_message.as_deref().unwrap_or_default());
            field(&mut out, &n.priority.to_string());
            field(
                &mut out,
                &n.event_time_ms.map(|t| t.to_string()).unwrap_or_default(),
            );
            field(&mut out, &n.buttons.len().to_string());
            for button in &n.buttons {
                field(&mut out, &button.title);
                field(&mut out, button.icon_url.as_deref().unwrap_or_default());
            }
            field(&mut out, n.image_url.as_deref().unwrap_or_default());
            field(&mut out, &n.items.len().to_string());
            for item in &n.items {
                field(&mut out, &item.title);
                field(&mut out, &item.message);
            }
            field(
                &mut out,
                &n.progress.map(|p| p.to_string()).unwrap_or_default(),
            );
            field(&mut out, if n.require_interaction { "1" } else { "0" });
            field(&mut out, if n.silent { "1" } else { "0" });
            field(&mut out, &n.created_ms.to_string());
            field(&mut out, &n.updated_ms.to_string());
        }
        out
    }

    pub fn from_state(state: &str) -> Result<ExtensionNotifications, String> {
        if state.len() > MAX_NOTIFICATION_STATE_BYTES {
            return Err(format!(
                "notification state exceeds {MAX_NOTIFICATION_STATE_BYTES} bytes"
            ));
        }
        let mut reader = StateReader { rest: state };
        if reader.line()? != "CRABBY-NOTIFICATIONS 1" {
            return Err("unknown notification state header".into());
        }
        let mut store = ExtensionNotifications::new();
        store.next_generated = reader
            .field()?
            .parse()
            .map_err(|_| "invalid generated counter in notification state".to_string())?;
        if store.next_generated == 0 {
            return Err("invalid generated counter in notification state".into());
        }
        let permission_count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid permission count in notification state".to_string())?;
        if permission_count > MAX_NOTIFICATIONS_TOTAL {
            return Err("permission count past cap in notification state".into());
        }
        for _ in 0..permission_count {
            let extension_id = reader.field()?;
            if !is_valid_extension_id(&extension_id) {
                return Err("invalid extension ID in notification state".into());
            }
            let level = NotificationPermissionLevel::parse(&reader.field()?)
                .ok_or_else(|| "invalid permission level in notification state".to_string())?;
            if store.permission.insert(extension_id, level).is_some() {
                return Err("duplicate permission level in notification state".into());
            }
        }
        let count: usize = reader
            .field()?
            .parse()
            .map_err(|_| "invalid notification count in notification state".to_string())?;
        if count > MAX_NOTIFICATIONS_TOTAL {
            return Err("notification count past cap in notification state".into());
        }
        for _ in 0..count {
            let opt = |value: String| {
                if value.is_empty() {
                    None
                } else {
                    Some(value)
                }
            };
            let extension_id = reader.field()?;
            let id = reader.field()?;
            let template = NotificationTemplate::parse(&reader.field()?)
                .ok_or_else(|| "invalid template in notification state".to_string())?;
            let icon_url = reader.field()?;
            let app_icon_mask_url = opt(reader.field()?);
            let title = reader.field()?;
            let message = reader.field()?;
            let context_message = opt(reader.field()?);
            let priority: i8 = reader
                .field()?
                .parse()
                .map_err(|_| "invalid priority in notification state".to_string())?;
            let event_raw = reader.field()?;
            let event_time_ms = if event_raw.is_empty() {
                None
            } else {
                Some(
                    event_raw
                        .parse()
                        .map_err(|_| "invalid eventTime in notification state".to_string())?,
                )
            };
            let button_count: usize = reader
                .field()?
                .parse()
                .map_err(|_| "invalid button count in notification state".to_string())?;
            if button_count > MAX_NOTIFICATION_BUTTONS {
                return Err("button count past cap in notification state".into());
            }
            let mut buttons = Vec::new();
            for _ in 0..button_count {
                buttons.push(NotificationButton {
                    title: reader.field()?,
                    icon_url: opt(reader.field()?),
                });
            }
            let image_url = opt(reader.field()?);
            let item_count: usize = reader
                .field()?
                .parse()
                .map_err(|_| "invalid item count in notification state".to_string())?;
            if item_count > MAX_NOTIFICATION_ITEMS {
                return Err("item count past cap in notification state".into());
            }
            let mut items = Vec::new();
            for _ in 0..item_count {
                items.push(NotificationItem {
                    title: reader.field()?,
                    message: reader.field()?,
                });
            }
            let progress_raw = reader.field()?;
            let progress = if progress_raw.is_empty() {
                None
            } else {
                Some(
                    progress_raw
                        .parse()
                        .map_err(|_| "invalid progress in notification state".to_string())?,
                )
            };
            let flag = |reader: &mut StateReader<'_>| -> Result<bool, String> {
                match reader.field()?.as_str() {
                    "1" => Ok(true),
                    "0" => Ok(false),
                    _ => Err("invalid flag in notification state".into()),
                }
            };
            let require_interaction = flag(&mut reader)?;
            let silent = flag(&mut reader)?;
            let created_ms: u64 = reader
                .field()?
                .parse()
                .map_err(|_| "invalid created time in notification state".to_string())?;
            let updated_ms: u64 = reader
                .field()?
                .parse()
                .map_err(|_| "invalid updated time in notification state".to_string())?;
            if updated_ms < created_ms {
                return Err("notification updated before it was created in state".into());
            }
            let notification = ExtNotification {
                extension_id,
                id,
                template,
                icon_url,
                app_icon_mask_url,
                title,
                message,
                context_message,
                priority,
                event_time_ms,
                buttons,
                image_url,
                items,
                progress,
                require_interaction,
                silent,
                created_ms,
                updated_ms,
            };
            validate_resolved(&notification)?;
            if store.count_for(&notification.extension_id) >= MAX_NOTIFICATIONS_PER_EXTENSION {
                return Err("too many notifications for one extension in state".into());
            }
            if store.permission_level(&notification.extension_id)
                == NotificationPermissionLevel::Denied
            {
                return Err("live notification for a denied extension in state".into());
            }
            let key = (notification.extension_id.clone(), notification.id.clone());
            if store.live.insert(key, notification).is_some() {
                return Err("duplicate notification in state".into());
            }
        }
        if !reader.rest.is_empty() {
            return Err("trailing data in notification state".into());
        }
        Ok(store)
    }
}

struct StateReader<'a> {
    rest: &'a str,
}

impl<'a> StateReader<'a> {
    fn line(&mut self) -> Result<&'a str, String> {
        let (line, rest) = self
            .rest
            .split_once('\n')
            .ok_or_else(|| "truncated notification state".to_string())?;
        self.rest = rest;
        Ok(line)
    }
    fn field(&mut self) -> Result<String, String> {
        let len: usize = self
            .line()?
            .parse()
            .map_err(|_| "invalid field length in notification state".to_string())?;
        if len > self.rest.len() {
            return Err("truncated notification state".into());
        }
        let (value, rest) = self.rest.split_at(len);
        let rest = rest
            .strip_prefix('\n')
            .ok_or_else(|| "malformed notification state field".to_string())?;
        self.rest = rest;
        Ok(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension_package::unpacked_extension_id;

    fn options() -> NotificationOptions {
        NotificationOptions {
            template: Some(NotificationTemplate::Basic),
            icon_url: Some("icon.png".into()),
            title: Some("Title".into()),
            message: Some("Message".into()),
            ..NotificationOptions::default()
        }
    }

    #[test]
    fn model_isolation_caps_and_persistence_hostile() {
        let a = unpacked_extension_id("/ext/a");
        let b = unpacked_extension_id("/ext/b");
        let mut store = ExtensionNotifications::new();
        store
            .create(&a, Some("crabby-generated-1"), &options(), 10)
            .unwrap();
        let generated = store.create(&a, None, &options(), 11).unwrap();
        assert_eq!(generated.id, "crabby-generated-2");
        store
            .create(&b, Some("crabby-generated-1"), &options(), 12)
            .unwrap();
        assert_eq!(store.count_for(&a), 2);
        assert_eq!(store.count_for(&b), 1);
        let mut bad = options();
        bad.priority = Some(9);
        assert!(store
            .create(&a, Some("crabby-generated-1"), &bad, 13)
            .is_err());
        assert_eq!(store.get(&a, "crabby-generated-1").unwrap().updated_ms, 10);
        let mut data = options();
        data.icon_url = Some("data:image/png;base64,iVBORw0KGgo=".into());
        assert!(store.create(&a, Some("data"), &data, 14).is_ok());
        let mut foreign = options();
        foreign.icon_url = Some(format!("chrome-extension://{b}/icon.png"));
        assert!(store.create(&a, Some("foreign"), &foreign, 15).is_err());
        let mut capped = ExtensionNotifications::new();
        for i in 0..MAX_NOTIFICATIONS_PER_EXTENSION {
            capped
                .create(&a, Some(&format!("n{i}")), &options(), 20)
                .unwrap();
        }
        assert!(capped.create(&a, Some("one-more"), &options(), 21).is_err());
        assert!(
            capped
                .create(&a, Some("n0"), &options(), 22)
                .unwrap()
                .replaced
        );
        let state = store.save_state();
        let restored = ExtensionNotifications::from_state(&state).unwrap();
        assert_eq!(restored, store);
        assert!(ExtensionNotifications::from_state(&state.replacen("basic", "bogus", 1)).is_err());
        assert!(ExtensionNotifications::from_state(&format!("{state}x")).is_err());
        assert!(ExtensionNotifications::from_state("CRABBY-NOTIFICATIONS 1\n").is_err());
    }
}
