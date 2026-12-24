//! Crabby Terminal core: shell profiles, tab model, PTY sessions.
//!
//! The VT grid/parser is the CrabbyFiles embedded-terminal model,
//! included by path so there is exactly one implementation while
//! this crate is isolated from the (concurrently edited) app crate.
//! Follow-up when the tree is clean: extract `terminal.rs` into a
//! shared `crates/terminal-core` and depend on it from both.
//! The PTY layer here is profile-aware (program + args), which the
//! embedded pane's fixed-shell spawn is not.

pub mod a11y_buffer;
pub mod agent;
pub mod announce;
pub mod bidi_guard;
pub mod bookmarks;
pub mod capabilities;
pub mod cast_playback;
pub mod charset;
pub mod color_quantize;
pub mod color_scheme;
pub mod command_analytics;
pub mod compose;
pub mod damage;
pub mod drop_quote;
pub mod env_model;
pub mod flow_control;
pub mod font_fallback;
pub mod graphics;
pub mod grid_codec;
pub mod history_analytics;
pub mod history_file;
pub mod host_osc;
pub mod i18n;
pub mod image_plan;
pub mod ime_plan;
pub mod input;
pub mod keybindings;
pub mod keyboard;
pub mod leap15;
pub mod leap16;
pub mod leap17;
pub mod leap18;
pub mod leap19;
pub mod leap20;
pub mod leap21;
pub mod leap22;
pub mod leap23;
pub mod link_policy;
pub mod links;
pub mod macro_plan;
pub mod mode_report;
pub mod mux_layout;
pub mod osc52;
pub mod osc8_registry;
pub mod panes;
pub mod paste_guard;
pub mod persistence;
pub mod profile_import;
pub mod profiles;
pub mod prompt_theme;
pub mod proof10;
pub mod proof11;
pub mod proof12;
pub mod proof13;
pub mod proof14;
pub mod proof15;
pub mod proof16;
pub mod proof17;
pub mod proof18;
pub mod proof19;
pub mod proof2;
pub mod proof20;
pub mod proof21;
pub mod proof22;
pub mod proof23;
pub mod proof24;
pub mod proof25;
pub mod proof3;
pub mod proof4;
pub mod proof5;
pub mod proof6;
pub mod proof7;
pub mod proof8;
pub mod proof9;
pub mod recording;
pub mod redact;
pub mod reflow_plan;
pub mod regex;
pub mod remote_session;
pub mod scrollback_codec;
pub mod scrollback_index;
pub mod search;
pub mod selection;
pub mod session;
pub mod sgr_state;
pub mod shell_integration;
pub mod snippets;
pub mod ssh_config;
pub mod tabs;
pub mod terminfo;
pub mod tmux_control;
pub mod triggers;
pub mod vt;
pub mod vt_geometry;
pub mod vt_stream;
pub mod width;
pub mod window_ops;
pub mod workspace_restore;

pub use agent::{
    ActionInfo as AgentActionInfo, AgentApi, AgentPermissions, AuditEntry as AgentAuditEntry,
    HealthInfo, ProfileInfo, SearchHit, TabSummary,
};

#[allow(dead_code)] // embedded-pane surface we do not all use
#[path = "../../app/src/terminal.rs"]
pub mod core;

/// Cell metrics, re-exported (the grid module's are `pub(crate)`).
pub const CELL_H: f32 = core::CELL_H;
pub const FONT_SIZE: f32 = core::FONT_SIZE;
