//! Wasm plugins in the app: discovery from the config directory,
//! command-palette entries, invocation with the current selection,
//! and performing the (already capability-checked) effects a plugin
//! requested. See `ui::plugin_wasm` for the sandbox and host ABI.

use crate::*;
use ui::PluginAction;

/// One command-palette row (built-in or plugin-provided).
pub(crate) struct PaletteItem {
    pub id: String,
    pub label: String,
    pub shortcut: String,
}

impl App {
    pub(crate) fn palette_items(&self) -> Vec<PaletteItem> {
        let mut items: Vec<PaletteItem> = features::COMMANDS
            .iter()
            .map(|(id, label, shortcut)| PaletteItem {
                id: id.to_string(),
                // Per-algorithm checksum-create commands share
                // one label template naming the manifest file
                // (and labelling weak algorithms weak).
                label: match features::checksum_create_alg(id) {
                    Some(alg) => {
                        let mut text = i18n::tf(
                            label,
                            &[("name", alg.manifest_name()), ("algorithm", alg.label())],
                        );
                        if alg.is_weak() {
                            text.push(' ');
                            text.push_str(&i18n::t("checksum.weak_note"));
                        }
                        text
                    }
                    None => i18n::t(label),
                },
                shortcut: shortcut.to_string(),
            })
            .collect();
        for plugin in &self.plugins {
            let manifest = plugin.manifest();
            for command in &manifest.commands {
                items.push(PaletteItem {
                    id: format!("plugin:{}/{}", manifest.id, command.id),
                    label: format!("{}: {}", manifest.name, command.title),
                    shortcut: command.shortcut.clone().unwrap_or_default(),
                });
            }
        }
        items
    }

    /// (Re)load plugins from the config directory. Returns a status
    /// line summarizing what loaded and what failed.
    pub(crate) fn reload_plugins(&mut self) -> String {
        let dir = settings::plugins_dir();
        let report = ui::discover_plugins(&dir);
        self.plugins = report.plugins;
        self.plugin_errors = report.errors;
        self.plugin_consent = report.pending_consent;
        let commands: usize = self
            .plugins
            .iter()
            .map(|p| p.manifest().commands.len())
            .sum();
        if self.plugins.is_empty() && self.plugin_errors.is_empty() {
            i18n::tf("plugin.none", &[("path", &dir.display().to_string())])
        } else if self.plugin_errors.is_empty() {
            i18n::tf(
                "plugin.loaded",
                &[
                    ("plugins", &i18n::fmt_int(self.plugins.len() as i64)),
                    ("commands", &i18n::fmt_int(commands as i64)),
                ],
            )
        } else {
            i18n::tf(
                "plugin.loaded_failed",
                &[
                    ("plugins", &i18n::fmt_int(self.plugins.len() as i64)),
                    ("failed", &i18n::fmt_int(self.plugin_errors.len() as i64)),
                    ("error", &self.plugin_errors[0]),
                ],
            )
        }
    }

    pub(crate) fn run_plugin_command(&mut self, namespaced: &str, window: &mut dyn Window) {
        let Some((plugin_id, command_id)) = namespaced.split_once('/') else {
            return;
        };
        let Some(index) = self
            .plugins
            .iter()
            .position(|p| p.manifest().id == plugin_id)
        else {
            self.tab().status = i18n::tf("plugin.not_loaded", &[("id", plugin_id)]);
            return;
        };
        let selection: Vec<String> = self
            .selected_entries()
            .iter()
            .map(|e| e.path.display().to_string())
            .collect();
        let current = self.tab_ref().current.display().to_string();
        let result = self.plugins[index].invoke(command_id, selection, &current);
        match result {
            Ok(run) => {
                let mut status = run.outcome.message.clone();
                for action in &run.actions {
                    match action {
                        PluginAction::Notify { .. } => {}
                        PluginAction::SetClipboard { text } => {
                            window.set_clipboard_text(text.clone());
                            status.get_or_insert_with(|| i18n::t("plugin.copied"));
                        }
                        PluginAction::OpenPath { path } => {
                            let path = PathBuf::from(path);
                            if path.is_dir() {
                                self.navigate(path);
                            } else {
                                let _ = platform::shell::open_path(&path);
                                status.get_or_insert_with(|| {
                                    i18n::tf(
                                        "main.opening",
                                        &[("name", &path.display().to_string())],
                                    )
                                });
                            }
                        }
                        PluginAction::RefreshListing => self.reload(),
                        PluginAction::ReadClipboard | PluginAction::Custom { .. } => {}
                    }
                }
                self.tab().status =
                    status
                        .or_else(|| run.logs.last().cloned())
                        .unwrap_or_else(|| {
                            i18n::tf(
                                "plugin.done",
                                &[("plugin", plugin_id), ("command", command_id)],
                            )
                        });
            }
            Err(e) => {
                self.tab().status = i18n::tf(
                    "plugin.error",
                    &[("id", plugin_id), ("error", &e.to_string())],
                );
            }
        }
    }
}

impl App {
    fn plugin_consent_rect(w: f32, h: f32) -> Rect {
        let bw = 540.0f32.min(w - 32.0);
        let bh = 340.0f32.min(h - 32.0);
        Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
    }

    /// First-run capability consent prompt (deny by default): lists
    /// exactly what the plugin requested; nothing is granted until
    /// the user allows it, and the decision persists in grants.toml.
    pub(crate) fn draw_plugin_consent(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(pending) = self.plugin_consent.first() else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x7700_0000));
        let r = Self::plugin_consent_rect(w, h);
        p.shadow(
            r,
            14.0,
            Point::new(0.0, 8.0),
            28.0,
            Color::from_argb_u32(0x5500_0000),
        );
        p.rounded_rect(r, 14.0, t.surface);
        p.border(r, 14.0, 1.0, t.border);
        text.draw(
            p,
            &i18n::t("plugin.consent_title"),
            r.left() + 24.0,
            r.top() + 42.0,
            18.0,
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                &i18n::tf(
                    "plugin.consent_body",
                    &[("name", &pending.name), ("version", &pending.version)],
                ),
                13.0,
                r.width() - 48.0,
            ),
            r.left() + 24.0,
            r.top() + 72.0,
            13.0,
            t.text_muted,
        );
        for (i, cap) in pending.requested.iter().take(9).enumerate() {
            text.draw(
                p,
                &text.fit(
                    &format!("\u{2022} {} ({})", cap.describe(), cap.as_str()),
                    13.0,
                    r.width() - 48.0,
                ),
                r.left() + 24.0,
                r.top() + 104.0 + i as f32 * 22.0,
                13.0,
                t.text,
            );
        }
        text.draw(
            p,
            &i18n::t("plugin.consent_hint"),
            r.left() + 24.0,
            r.bottom() - 72.0,
            12.0,
            t.text_muted,
        );
        let deny = Rect::new(r.left() + 24.0, r.bottom() - 56.0, 140.0, 40.0);
        let allow = Rect::new(r.right() - 164.0, r.bottom() - 56.0, 140.0, 40.0);
        self.draw_segment(p, text, deny, &i18n::t("plugin.consent_deny"), false);
        self.draw_segment(p, text, allow, &i18n::t("plugin.consent_allow"), true);
    }

    pub(crate) fn answer_plugin_consent(&mut self, allow: bool) {
        if self.plugin_consent.is_empty() {
            return;
        }
        let pending = self.plugin_consent.remove(0);
        let granted = if allow {
            pending.requested.clone()
        } else {
            ui::PermissionSet::new()
        };
        if let Err(e) = ui::save_plugin_grant(&settings::plugins_dir(), &pending.id, &granted) {
            self.tab().status =
                i18n::tf("plugin.consent_save_failed", &[("error", &e.to_string())]);
            return;
        }
        if allow {
            // Granted means a loaded plugin actually received it:
            // a missing plugin or a failed apply must not report
            // success, and a failed apply rolls the saved grant
            // back so the next reload does not silently grant it.
            let Some(plugin) = self
                .plugins
                .iter_mut()
                .find(|p| p.manifest().id == pending.id)
            else {
                let _ = ui::save_plugin_grant(
                    &settings::plugins_dir(),
                    &pending.id,
                    &ui::PermissionSet::new(),
                );
                self.tab().status = i18n::tf("plugin.not_loaded", &[("id", &pending.id)]);
                return;
            };
            if let Err(e) = plugin.apply_grant(granted) {
                let _ = ui::save_plugin_grant(
                    &settings::plugins_dir(),
                    &pending.id,
                    &ui::PermissionSet::new(),
                );
                self.tab().status = i18n::tf(
                    "plugin.error",
                    &[("id", &pending.id), ("error", &e.to_string())],
                );
                return;
            }
            self.tab().status = i18n::tf("plugin.consent_granted", &[("id", &pending.id)]);
        } else {
            self.tab().status = i18n::tf("plugin.consent_denied", &[("id", &pending.id)]);
        }
    }

    pub(crate) fn plugin_consent_key(&mut self, key: Key) -> bool {
        if self.plugin_consent.is_empty() {
            return false;
        }
        match key {
            // Deliberately no Enter-to-allow: granting capabilities
            // takes an explicit A or a click on Allow.
            Key::Char('a') | Key::Char('A') => self.answer_plugin_consent(true),
            Key::Escape => self.answer_plugin_consent(false),
            _ => {}
        }
        true
    }

    pub(crate) fn plugin_consent_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.plugin_consent.is_empty() {
            return false;
        }
        let r = Self::plugin_consent_rect(w, h);
        let deny = Rect::new(r.left() + 24.0, r.bottom() - 56.0, 140.0, 40.0);
        let allow = Rect::new(r.right() - 164.0, r.bottom() - 56.0, 140.0, 40.0);
        if allow.contains(Point::new(x, y)) {
            self.answer_plugin_consent(true);
        } else if deny.contains(Point::new(x, y)) {
            self.answer_plugin_consent(false);
        }
        true
    }
}
