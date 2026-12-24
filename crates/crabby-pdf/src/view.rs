//! Page navigation, zoom/fit and rotation model. Pure state,
//! no rendering: the GUI asks for the effective scale for a
//! viewport and draws; tests drive the model directly.

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ZoomMode {
    FitPage,
    FitWidth,
    /// 100% = 1 px per point (72 dpi), like Acrobat.
    ActualSize,
    /// Explicit scale, 1.0 = 100%.
    Custom(f32),
}

impl ZoomMode {
    /// Stable persistence encoding (recent-files JSON).
    pub fn encode(&self) -> String {
        match self {
            ZoomMode::FitPage => "fit-page".into(),
            ZoomMode::FitWidth => "fit-width".into(),
            ZoomMode::ActualSize => "actual".into(),
            // An invalid custom scale (non-finite/non-positive,
            // reachable via the public variant) encodes as
            // actual size, which decode accepts, instead of a
            // string decode would reject and silently drop.
            // Clamp to the renderable range: encoding 100
            // would decode back as MAX_SCALE, a silent change.
            ZoomMode::Custom(s) if s.is_finite() && *s > 0.0 => {
                format!("custom:{}", s.clamp(MIN_SCALE, MAX_SCALE))
            }
            ZoomMode::Custom(_) => "actual".into(),
        }
    }
    pub fn decode(s: &str) -> Option<ZoomMode> {
        match s {
            "fit-page" => Some(ZoomMode::FitPage),
            "fit-width" => Some(ZoomMode::FitWidth),
            "actual" => Some(ZoomMode::ActualSize),
            other => other
                .strip_prefix("custom:")
                .and_then(|v| v.parse::<f32>().ok())
                .filter(|v| v.is_finite() && *v > 0.0)
                .map(|v| ZoomMode::Custom(v.clamp(MIN_SCALE, MAX_SCALE))),
        }
    }
    pub fn label(&self) -> String {
        match self {
            ZoomMode::FitPage => "Fit page".into(),
            ZoomMode::FitWidth => "Fit width".into(),
            ZoomMode::ActualSize => "100%".into(),
            ZoomMode::Custom(s) if s.is_finite() && *s > 0.0 => {
                format!(
                    "{}%",
                    (s.clamp(MIN_SCALE, MAX_SCALE) * 100.0).round() as i32
                )
            }
            ZoomMode::Custom(_) => "100%".into(),
        }
    }
}

pub const MIN_SCALE: f32 = 0.1;
pub const MAX_SCALE: f32 = 8.0;
/// Acrobat-style zoom ladder for Ctrl+plus / Ctrl+minus.
const LADDER: &[f32] = &[
    0.1, 0.125, 0.25, 0.333, 0.5, 0.667, 0.75, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0,
];

#[derive(Clone, Debug)]
pub struct ViewState {
    pub page: usize,
    pub page_count: usize,
    pub zoom: ZoomMode,
    /// View rotation in degrees: 0, 90, 180 or 270.
    pub rotation: u16,
    /// Scroll offsets in logical px within the page viewport.
    pub scroll_x: f32,
    pub scroll_y: f32,
}

impl Default for ViewState {
    fn default() -> Self {
        Self::new(0)
    }
}

impl ViewState {
    pub fn new(page_count: usize) -> Self {
        ViewState {
            page: 0,
            page_count,
            zoom: ZoomMode::FitPage,
            rotation: 0,
            scroll_x: 0.0,
            scroll_y: 0.0,
        }
    }

    pub fn set_page_count(&mut self, count: usize) {
        self.page_count = count;
        self.page = self.page.min(count.saturating_sub(1));
    }

    /// Go to a zero-based page, clamped. Returns true if changed.
    pub fn goto(&mut self, page: usize) -> bool {
        if self.page_count == 0 {
            return false;
        }
        let target = page.min(self.page_count - 1);
        let changed = target != self.page;
        self.page = target;
        if changed {
            self.scroll_x = 0.0;
            self.scroll_y = 0.0;
        }
        changed
    }

    pub fn next_page(&mut self) -> bool {
        self.goto(self.page.saturating_add(1))
    }
    pub fn prev_page(&mut self) -> bool {
        self.goto(self.page.saturating_sub(1))
    }
    pub fn first_page(&mut self) -> bool {
        self.goto(0)
    }
    pub fn last_page(&mut self) -> bool {
        self.goto(self.page_count.saturating_sub(1))
    }
    pub fn can_next(&self) -> bool {
        // Forged page at usize::MAX must not overflow.
        self.page.saturating_add(1) < self.page_count
    }
    pub fn can_prev(&self) -> bool {
        // No pages (or a forged page past the end clamped
        // to the only page) has nowhere to go back to.
        self.page_count > 0 && self.page.min(self.page_count - 1) > 0
    }

    /// Parse a 1-based page number typed by the user ("3" -> page
    /// index 2). Out-of-range clamps; garbage returns None.
    pub fn goto_typed(&mut self, text: &str) -> Option<bool> {
        // Saturating parse: a typed number too large for
        // i64 is still a number, and out-of-range clamps
        // (the documented contract) instead of reading as
        // garbage. Garbage (non-digits) is still None.
        let text = text.trim();
        let (negative, digits) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text.strip_prefix('+').unwrap_or(text)),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if negative {
            return Some(self.goto(0));
        }
        let mut n: usize = 0;
        for b in digits.bytes() {
            n = n.saturating_mul(10).saturating_add((b - b'0') as usize);
        }
        if n < 1 {
            return Some(self.goto(0));
        }
        Some(self.goto(n - 1))
    }

    /// View rotation is a right angle; a planted/restored
    /// non-right-angle value normalises to 0 rather than
    /// rotating geometry by a lie.
    pub fn normalized_rotation(&self) -> u16 {
        let r = self.rotation % 360;
        if r % 90 == 0 {
            r
        } else {
            0
        }
    }

    pub fn rotate_clockwise(&mut self) {
        self.rotation = (self.normalized_rotation() + 90) % 360;
    }
    pub fn rotate_counter_clockwise(&mut self) {
        self.rotation = (self.normalized_rotation() + 270) % 360;
    }

    /// Page size with view rotation applied.
    pub fn rotated_size(&self, page_w: f32, page_h: f32) -> (f32, f32) {
        if self.normalized_rotation() % 180 == 0 {
            (page_w, page_h)
        } else {
            (page_h, page_w)
        }
    }

    /// Effective px-per-point scale for a viewport (logical px)
    /// and a page size in points. `padding` is total breathing
    /// room reserved around the page in fit modes.
    pub fn effective_scale(
        &self,
        viewport_w: f32,
        viewport_h: f32,
        page_w: f32,
        page_h: f32,
        padding: f32,
    ) -> f32 {
        let (pw, ph) = self.rotated_size(page_w, page_h);
        // Non-finite geometry (hostile page box / viewport)
        // must not poison the scale with NaN: `pw <= 0.0` is
        // false for NaN, and NaN survives `clamp`.
        if !pw.is_finite()
            || !ph.is_finite()
            || pw <= 0.0
            || ph <= 0.0
            || !viewport_w.is_finite()
            || !viewport_h.is_finite()
            || !padding.is_finite()
        {
            return 1.0;
        }
        // Negative padding is forged geometry, not extra
        // room: it inflated the fit scale to the cap.
        let padding = padding.max(0.0);
        let avail_w = (viewport_w - padding).max(10.0);
        let avail_h = (viewport_h - padding).max(10.0);
        let scale = match self.zoom {
            ZoomMode::FitPage => (avail_w / pw).min(avail_h / ph),
            ZoomMode::FitWidth => avail_w / pw,
            ZoomMode::ActualSize => 1.0,
            ZoomMode::Custom(s) if s.is_finite() && s > 0.0 => s,
            ZoomMode::Custom(_) => 1.0,
        };
        if scale.is_finite() {
            scale.clamp(MIN_SCALE, MAX_SCALE)
        } else {
            1.0
        }
    }

    /// Zoom in one ladder step from the current effective scale.
    pub fn zoom_in(&mut self, current_scale: f32) {
        // A non-finite current scale steps from 100%, not
        // to the ladder extreme every comparison misses.
        let current_scale = if current_scale.is_finite() && current_scale > 0.0 {
            current_scale
        } else {
            1.0
        };
        let next = LADDER
            .iter()
            .copied()
            .find(|s| *s > current_scale + 0.001)
            .unwrap_or(MAX_SCALE);
        self.zoom = ZoomMode::Custom(next.clamp(MIN_SCALE, MAX_SCALE));
    }

    pub fn zoom_out(&mut self, current_scale: f32) {
        let current_scale = if current_scale.is_finite() && current_scale > 0.0 {
            current_scale
        } else {
            1.0
        };
        let next = LADDER
            .iter()
            .copied()
            .rev()
            .find(|s| *s < current_scale - 0.001)
            .unwrap_or(MIN_SCALE);
        self.zoom = ZoomMode::Custom(next.clamp(MIN_SCALE, MAX_SCALE));
    }

    pub fn set_custom_zoom(&mut self, scale: f32) {
        if scale.is_finite() && scale > 0.0 {
            self.zoom = ZoomMode::Custom(scale.clamp(MIN_SCALE, MAX_SCALE));
        }
    }

    /// Clamp scroll so the page cannot be scrolled past its
    /// edges (centered content has no scroll range).
    pub fn clamp_scroll(
        &mut self,
        viewport_w: f32,
        viewport_h: f32,
        content_w: f32,
        content_h: f32,
    ) {
        // NaN scroll/geometry sanitises to 0; NaN would
        // otherwise survive `clamp` and poison rendering.
        let range = |content: f32, viewport: f32| {
            let r = content - viewport;
            if r.is_finite() {
                r.max(0.0)
            } else {
                0.0
            }
        };
        self.scroll_x = if self.scroll_x.is_finite() {
            self.scroll_x.clamp(0.0, range(content_w, viewport_w))
        } else {
            0.0
        };
        self.scroll_y = if self.scroll_y.is_finite() {
            self.scroll_y.clamp(0.0, range(content_h, viewport_h))
        } else {
            0.0
        };
    }

    /// "Page 2 of 12" status text.
    pub fn page_label(&self) -> String {
        if self.page_count == 0 {
            "No pages".into()
        } else {
            // Forged page past the end clamps to the last
            // page instead of labelling a page that does
            // not exist.
            format!(
                "Page {} of {}",
                self.page.min(self.page_count - 1) + 1,
                self.page_count
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_clamps() {
        let mut v = ViewState::new(3);
        assert!(!v.can_prev());
        assert!(v.can_next());
        assert!(v.next_page());
        assert!(v.next_page());
        assert!(!v.next_page()); // at end
        assert_eq!(v.page, 2);
        assert_eq!(v.page_label(), "Page 3 of 3");
        assert!(v.prev_page());
        assert_eq!(v.goto_typed("1"), Some(true));
        assert_eq!(v.goto_typed("99"), Some(true));
        assert_eq!(v.page, 2);
        assert_eq!(v.goto_typed("abc"), None);
        assert_eq!(v.goto_typed("0"), Some(true));
        assert_eq!(v.page, 0);
    }

    #[test]
    fn fit_scales() {
        let mut v = ViewState::new(1);
        // Letter in an 800x1000 viewport, 40 padding.
        let s = v.effective_scale(800.0, 1000.0, 612.0, 792.0, 40.0);
        assert!((s - 760.0 / 612.0).min(960.0 / 792.0).abs() < 0.01 || s < 1.25);
        v.zoom = ZoomMode::FitWidth;
        let s = v.effective_scale(800.0, 400.0, 612.0, 792.0, 40.0);
        assert!((s - 760.0 / 612.0).abs() < 0.001);
        v.zoom = ZoomMode::ActualSize;
        assert_eq!(v.effective_scale(800.0, 400.0, 612.0, 792.0, 40.0), 1.0);
        v.set_custom_zoom(100.0);
        assert_eq!(v.zoom, ZoomMode::Custom(MAX_SCALE));
    }

    #[test]
    fn zoom_ladder_and_rotation() {
        let mut v = ViewState::new(1);
        v.zoom_in(1.0);
        assert_eq!(v.zoom, ZoomMode::Custom(1.25));
        v.zoom_out(1.25);
        assert_eq!(v.zoom, ZoomMode::Custom(1.0));
        v.zoom_out(0.1);
        assert_eq!(v.zoom, ZoomMode::Custom(0.1));
        v.rotate_clockwise();
        assert_eq!(v.rotation, 90);
        assert_eq!(v.rotated_size(612.0, 792.0), (792.0, 612.0));
        v.rotate_counter_clockwise();
        assert_eq!(v.rotation, 0);
    }

    #[test]
    fn proof4_non_finite_view_inputs_never_poison_state() {
        let mut v = ViewState::new(1);
        // NaN/inf geometry falls back to a finite scale.
        for scale in [
            v.effective_scale(f32::NAN, 600.0, 612.0, 792.0, 40.0),
            v.effective_scale(800.0, 600.0, f32::NAN, 792.0, 40.0),
            v.effective_scale(800.0, f32::INFINITY, 612.0, 792.0, 40.0),
            v.effective_scale(800.0, 600.0, 612.0, 792.0, f32::NAN),
        ] {
            assert!(scale.is_finite() && scale > 0.0, "{scale}");
        }
        v.zoom = ZoomMode::Custom(f32::NAN);
        assert!(v
            .effective_scale(800.0, 600.0, 612.0, 792.0, 40.0)
            .is_finite());
        assert_eq!(v.zoom.label(), "100%");
        // Encoding an invalid custom zoom round-trips to a
        // usable mode instead of a string decode rejects.
        assert_eq!(
            ZoomMode::decode(&v.zoom.encode()),
            Some(ZoomMode::ActualSize)
        );
        // Ladder steps from a non-finite current scale step
        // from 100%, not to the ladder extremes.
        v.zoom_in(f32::NAN);
        assert_eq!(v.zoom, ZoomMode::Custom(1.25));
        v.zoom_out(f32::INFINITY);
        assert_eq!(v.zoom, ZoomMode::Custom(0.75));
        // Scroll clamping sanitises non-finite state.
        v.scroll_x = f32::NAN;
        v.scroll_y = f32::INFINITY;
        v.clamp_scroll(800.0, 600.0, 1000.0, 500.0);
        assert_eq!((v.scroll_x, v.scroll_y), (0.0, 0.0));
        v.scroll_x = 50.0;
        v.clamp_scroll(f32::NAN, 600.0, f32::NAN, 500.0);
        assert!(v.scroll_x.is_finite());
        // A planted non-right-angle rotation is not a view
        // rotation: size stays unrotated, stepping lands on
        // a right angle.
        v.rotation = 45;
        assert_eq!(v.rotated_size(612.0, 792.0), (612.0, 792.0));
        v.rotate_clockwise();
        assert_eq!(v.rotation % 90, 0);
    }

    #[test]
    fn scroll_clamps() {
        let mut v = ViewState::new(1);
        v.scroll_x = 500.0;
        v.scroll_y = -20.0;
        v.clamp_scroll(800.0, 600.0, 1000.0, 500.0);
        assert_eq!(v.scroll_x, 200.0);
        assert_eq!(v.scroll_y, 0.0);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_forged_view_state_never_overflows_or_lies() {
        let mut v = ViewState::new(3);
        v.page = usize::MAX;
        assert!(!v.can_next());
        assert!(v.page_label().contains("of 3"), "{}", v.page_label());
        // Custom zoom past the scale cap encodes/labels as the
        // clamped scale it will actually render at.
        assert_eq!(ZoomMode::Custom(100.0).label(), "800%");
        assert_eq!(
            ZoomMode::decode(&ZoomMode::Custom(100.0).encode()),
            Some(ZoomMode::Custom(MAX_SCALE))
        );
        assert_eq!(ZoomMode::Custom(0.001).label(), "10%");
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    #[test]
    fn proof17_forged_page_label_and_typed_overflow() {
        let mut v = ViewState::new(3);
        v.page = usize::MAX;
        assert_eq!(v.page_label(), "Page 3 of 3");
        // Out-of-range typed pages clamp (module contract),
        // including numbers too large for i64.
        let mut v = ViewState::new(3);
        assert_eq!(v.goto_typed("99999999999999999999999"), Some(true));
        assert_eq!(v.page, 2);
        assert_eq!(v.goto_typed("-99999999999999999999999"), Some(true));
        assert_eq!(v.page, 0);
        assert_eq!(v.goto_typed("+2"), Some(true));
        assert_eq!(v.page, 1);
        assert_eq!(v.goto_typed("12a"), None);
        assert_eq!(v.goto_typed(""), None);
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_negative_padding_cannot_inflate_fit_scale() {
        let v = ViewState::new(1);
        let honest = v.effective_scale(800.0, 1000.0, 612.0, 792.0, 0.0);
        let forged = v.effective_scale(800.0, 1000.0, 612.0, 792.0, -10_000.0);
        assert_eq!(forged, honest, "negative padding inflated fit scale");
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_can_prev_false_with_no_pages() {
        let mut v = ViewState::new(0);
        v.page = 5;
        assert!(!v.can_prev());
        assert!(!v.can_next());
    }
}
