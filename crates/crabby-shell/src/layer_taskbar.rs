//! Driving the shell taskbar as a Wayland layer surface.
//!
//! Opt-in only, default off: `CRABBY_SHELL_LAYER_TASKBAR=1`
//! (or `--layer-taskbar`) together with the native Wayland
//! backend (`CRABBY_BACKEND=wayland`). Anything else — flag
//! unset, X11/Windows/macOS backend, compositor without
//! `zwlr_layer_shell_v1` (e.g. GNOME/Mutter), create failure —
//! falls back to the ordinary shell window and says why; the
//! taskbar is never silently a layer surface that is not one.
//!
//! What is wired: create the `crabby-taskbar` layer surface
//! (top layer, bottom+left+right anchor, exclusive zone =
//! bar height) through the generic `platform::Window` layer
//! methods, present the rendered taskbar strip to it at the
//! surface's own scale, route its pointer input back into the
//! shell's click/hover handling with coordinates translated
//! into shell space, reconfigure in place when the bar height
//! changes, and drop back to toplevel-only if the compositor
//! closes the surface.
//!
//! Honest limits: the desktop/panels still live in the
//! ordinary shell window (so the taskbar strip is mirrored
//! there until panels get their own surfaces), keyboard
//! interactivity is `none` (a taskbar must not steal focus;
//! launcher/launcher-search keyboard needs its own overlay
//! surface), no per-output choice yet (compositor places it),
//! and this is mock-compositor verified only — no real
//! compositor was available in the dev VM.

use platform::layer_shell::{expected_device_size, LayerSurfaceConfig};
use platform::{Event, MouseButton, Window};

/// Env var that opts in. Default (unset/`0`) is off.
pub const ENV_ENABLE: &str = "CRABBY_SHELL_LAYER_TASKBAR";

/// Decide whether layer-taskbar driving was requested.
/// `Ok(true)` only for an explicit opt-in on the Wayland
/// backend; `Err(reason)` for an opt-in that cannot be
/// honoured (caller logs it and falls back); `Ok(false)` for
/// no opt-in (the default, silent).
pub fn requested(flag: bool, env: Option<&str>, backend: Option<&str>) -> Result<bool, String> {
    let env_on = matches!(env, Some("1") | Some("true") | Some("taskbar"));
    if !flag && !env_on {
        return Ok(false);
    }
    match backend {
        Some("wayland") => Ok(true),
        other => Err(format!(
            "{ENV_ENABLE} needs CRABBY_BACKEND=wayland (backend is {}); \
             taskbar stays in the ordinary shell window",
            other.unwrap_or("x11 (default)")
        )),
    }
}

/// One routed layer-taskbar happening, already translated
/// into shell coordinates (`y` includes the desktop height
/// above the bar, so existing click/hover geometry applies).
#[derive(Clone, Debug, PartialEq)]
pub enum TaskbarAction {
    /// Configured size or scale changed: re-render the strip.
    Redraw,
    Hover {
        x: f32,
        y: f32,
    },
    Click {
        x: f32,
        y: f32,
        right: bool,
    },
    /// Compositor closed the surface: caller drops to
    /// toplevel-only and surfaces the fallback in the UI.
    Closed,
    /// Input we deliberately do not act on (keyboard with
    /// interactivity `none`, focus, wheel over the bar).
    Ignored,
}

/// Live layer-taskbar state the shell binary drives.
#[derive(Clone, Debug)]
pub struct TaskbarLayer {
    pub id: u32,
    /// Bar height last requested from the compositor.
    pub requested_h: u32,
    /// Configured logical size, once the compositor replies.
    pub logical: Option<(u32, u32)>,
    /// Per-surface scale (1.0 until the compositor says).
    pub scale: f32,
    pub closed: bool,
}

impl TaskbarLayer {
    /// Create the surface on `window`. Errors are fallback
    /// reasons for the caller to log, never fatal.
    pub fn start(window: &mut dyn Window, bar_h: u32) -> Result<TaskbarLayer, String> {
        let bar_h = bar_h.clamp(24, 240);
        if window.layer_shell_version().is_none() {
            return Err(
                "compositor does not advertise zwlr_layer_shell_v1 (GNOME?); \
                 taskbar stays in the ordinary shell window"
                    .into(),
            );
        }
        let id = window.create_layer_surface(LayerSurfaceConfig::taskbar(bar_h))?;
        Ok(TaskbarLayer {
            id,
            requested_h: bar_h,
            logical: None,
            scale: 1.0,
            closed: false,
        })
    }

    /// Device-pixel frame size to render/present, once
    /// configured. Uses the same rounding the platform
    /// presentation planner pins, so the frame is accepted
    /// instead of rejected as a scale mismatch.
    pub fn device_size(&self) -> Option<(u32, u32)> {
        // Forged scale/closed state gets the same gate
        // on_event enforces (proof22).
        if self.closed || !self.scale.is_finite() || self.scale <= 0.0 || self.scale > 8.0 {
            return None;
        }
        let logical = self.logical?;
        let scale_120 = ((self.scale * 120.0).round() as u32).max(1);
        Some(expected_device_size(logical, scale_120))
    }

    /// Logical width to render the shell frame at (the layer
    /// spans the output, which may differ from the toplevel).
    pub fn render_width(&self, fallback: u32) -> u32 {
        self.logical.map(|(w, _)| w).unwrap_or(fallback).max(1)
    }

    /// Fold one layer event into state and say what the shell
    /// should do. `shell_h`/`bar_h` are the shell window's
    /// logical height and bar height, for y translation.
    pub fn on_event(&mut self, event: Event, shell_h: f32, bar_h: f32) -> TaskbarAction {
        // A closed surface emits nothing and mutates nothing
        // (proof14: clicks/redraws after Close).
        if self.closed {
            return TaskbarAction::Ignored;
        }
        let y_off = (shell_h - bar_h).max(0.0);
        match event {
            Event::Resize { width, height } => {
                self.logical = Some((width.max(1), height.max(1)));
                TaskbarAction::Redraw
            }
            Event::ScaleChanged { scale } => {
                if scale.is_finite() && scale > 0.0 && scale <= 8.0 {
                    self.scale = scale;
                    TaskbarAction::Redraw
                } else {
                    TaskbarAction::Ignored
                }
            }
            Event::MouseMove { x, y, .. } => TaskbarAction::Hover {
                x: x as f32,
                y: y as f32 + y_off,
            },
            Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            } => TaskbarAction::Click {
                x: x as f32,
                y: y as f32 + y_off,
                right: false,
            },
            Event::MouseDown {
                x,
                y,
                button: MouseButton::Right,
                ..
            } => TaskbarAction::Click {
                x: x as f32,
                y: y as f32 + y_off,
                right: true,
            },
            Event::Close => {
                self.closed = true;
                TaskbarAction::Closed
            }
            _ => TaskbarAction::Ignored,
        }
    }

    /// If the bar height changed (density/settings), ask the
    /// compositor to reconfigure in place. Returns whether a
    /// reconfigure was sent; errors are fallback reasons.
    pub fn sync_bar_height(&mut self, window: &mut dyn Window, bar_h: u32) -> Result<bool, String> {
        let bar_h = bar_h.clamp(24, 240);
        if self.closed || bar_h == self.requested_h {
            return Ok(false);
        }
        window.reconfigure_layer_surface(self.id, LayerSurfaceConfig::taskbar(bar_h))?;
        self.requested_h = bar_h;
        Ok(true)
    }
}

/// Crop the bottom `strip_h` device rows (the taskbar) out of
/// a full shell framebuffer. `None` on impossible geometry —
/// the caller then skips the layer present instead of
/// presenting a stretched or partial strip.
pub fn crop_taskbar_strip(
    frame: &[u32],
    width: u32,
    height: u32,
    strip_h: u32,
) -> Option<Vec<u32>> {
    if width == 0 || height == 0 || strip_h == 0 || strip_h > height {
        return None;
    }
    let (w, h, s) = (width as usize, height as usize, strip_h as usize);
    if frame.len() < w.checked_mul(h)? {
        return None;
    }
    Some(frame[w * (h - s)..w * h].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform::Modifiers;

    #[test]
    fn opt_in_is_default_off_and_wayland_only() {
        assert_eq!(requested(false, None, Some("wayland")), Ok(false));
        assert_eq!(requested(false, Some("0"), Some("wayland")), Ok(false));
        assert_eq!(requested(false, Some("1"), Some("wayland")), Ok(true));
        assert_eq!(requested(true, None, Some("wayland")), Ok(true));
        // Opt-in without the Wayland backend: named fallback.
        let err = requested(false, Some("1"), None).unwrap_err();
        assert!(err.contains("CRABBY_BACKEND=wayland"), "{err}");
        assert!(requested(true, None, Some("x11")).is_err());
    }

    #[test]
    fn events_translate_into_shell_coordinates() {
        let mut layer = TaskbarLayer {
            id: 7,
            requested_h: 56,
            logical: None,
            scale: 1.0,
            closed: false,
        };
        assert_eq!(
            layer.on_event(
                Event::Resize {
                    width: 1920,
                    height: 56
                },
                800.0,
                56.0
            ),
            TaskbarAction::Redraw
        );
        assert_eq!(
            layer.on_event(Event::ScaleChanged { scale: 1.25 }, 800.0, 56.0),
            TaskbarAction::Redraw
        );
        // 1920x56 at 125% -> 2400x70 device pixels.
        assert_eq!(layer.device_size(), Some((2400, 70)));
        assert_eq!(layer.render_width(1280), 1920);
        // Click at layer y=28 lands at shell y=800-56+28.
        assert_eq!(
            layer.on_event(
                Event::MouseDown {
                    x: 40,
                    y: 28,
                    button: MouseButton::Left,
                    modifiers: Modifiers::NONE,
                },
                800.0,
                56.0
            ),
            TaskbarAction::Click {
                x: 40.0,
                y: 772.0,
                right: false
            }
        );
        assert_eq!(
            layer.on_event(Event::Close, 800.0, 56.0),
            TaskbarAction::Closed
        );
        assert!(layer.closed);
        // Keyboard on a no-interactivity taskbar is not acted on.
        assert_eq!(
            layer.on_event(Event::Text("a".into()), 800.0, 56.0),
            TaskbarAction::Ignored
        );
    }

    #[test]
    fn crop_takes_exactly_the_bottom_strip() {
        let frame: Vec<u32> = (0..4 * 3).collect();
        assert_eq!(
            crop_taskbar_strip(&frame, 4, 3, 1),
            Some(vec![8, 9, 10, 11])
        );
        assert_eq!(crop_taskbar_strip(&frame, 4, 3, 3), Some(frame.clone()));
        assert_eq!(crop_taskbar_strip(&frame, 4, 3, 4), None);
        assert_eq!(crop_taskbar_strip(&frame, 4, 3, 0), None);
        assert_eq!(crop_taskbar_strip(&frame[..5], 4, 3, 1), None);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    use platform::Modifiers;
    #[test]
    fn proof14_closed_surface_ignores_events_and_scale_bounded() {
        let mut layer = TaskbarLayer {
            id: 7,
            requested_h: 56,
            logical: Some((1920, 56)),
            scale: 1.0,
            closed: false,
        };
        assert_eq!(
            layer.on_event(Event::ScaleChanged { scale: 1e30 }, 800.0, 56.0),
            TaskbarAction::Ignored
        );
        assert_eq!(layer.scale, 1.0);
        assert_eq!(
            layer.on_event(Event::Close, 800.0, 56.0),
            TaskbarAction::Closed
        );
        for ev in [
            Event::Resize {
                width: 10,
                height: 10,
            },
            Event::ScaleChanged { scale: 2.0 },
            Event::MouseMove {
                x: 1,
                y: 1,
                modifiers: Modifiers::NONE,
            },
            Event::MouseDown {
                x: 1,
                y: 1,
                button: MouseButton::Left,
                modifiers: Modifiers::NONE,
            },
        ] {
            assert_eq!(layer.on_event(ev, 800.0, 56.0), TaskbarAction::Ignored);
        }
        assert_eq!((layer.logical, layer.scale), (Some((1920, 56)), 1.0));
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_device_size_refuses_forged_scale_and_closed() {
        for (scale, closed) in [
            (f32::NAN, false),
            (f32::INFINITY, false),
            (0.0, false),
            (100.0, false),
            (1.0, true),
        ] {
            let layer = TaskbarLayer {
                id: 7,
                requested_h: 56,
                logical: Some((1920, 56)),
                scale,
                closed,
            };
            assert_eq!(layer.device_size(), None, "scale {scale} closed {closed}");
        }
    }
}
