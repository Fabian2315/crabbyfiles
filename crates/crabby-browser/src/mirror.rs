//! Leap-18/19 RTL mirroring for internal pages, the find bar,
//! dialogs, and (Leap-19) the start/about bodies plus the
//! print and autofill panels -- the pure layout planner
//! behind the shell paint.
//!
//! Leap-16 mirrored the chrome (tab strip, toolbar, bookmarks
//! bar, menu, omnibox, status bar) with `strip::mirror_x`.
//! Internal-page bodies (history / bookmarks / reading /
//! downloads / settings / permissions rows), the find bar and
//! the modal dialogs (script, clear-data, chrome editor) still
//! laid out left-to-right under an Arabic locale. This module
//! is the shared logical-layout vocabulary those surfaces now
//! paint through: every rect is described in *logical* terms
//! (leading / trailing edge, flow from the leading edge,
//! start-aligned text) and resolved to physical coordinates
//! for the locale direction. LTR resolution is the identity
//! the old hand-placed coordinates produced, so only RTL
//! paint moves. Page content is never mirrored -- only the
//! browser's own chrome and internal pages.
//!
//! Hit rects come from the same resolved rects the painter
//! draws, so a mirrored button is clickable where it paints.

/// A physical rect in window coordinates (the shell converts
/// to its `foundation::Rect` at the paint boundary).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl MRect {
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn right(&self) -> f32 {
        self.x + self.w
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }
    pub fn center_x(&self) -> f32 {
        self.x + self.w / 2.0
    }
    pub fn center_y(&self) -> f32 {
        self.y + self.h / 2.0
    }
    /// This rect mirrored inside `container` for RTL, or
    /// itself for LTR. Mirroring twice is the identity.
    pub fn mirrored_in(&self, container: MRect, rtl: bool) -> MRect {
        if rtl {
            MRect::new(
                container.x + (container.right() - self.right()),
                self.y,
                self.w,
                self.h,
            )
        } else {
            *self
        }
    }
}

/// Rect anchored to the *leading* edge of `container`:
/// `inset` from the left in LTR, from the right in RTL.
/// This is where titles, icons and first-in-flow controls go.
pub fn leading(container: MRect, inset: f32, y: f32, w: f32, h: f32, rtl: bool) -> MRect {
    let x = if rtl {
        container.right() - inset - w
    } else {
        container.x + inset
    };
    MRect::new(x, y, w, h)
}

/// Rect anchored to the *trailing* edge of `container`:
/// `inset` from the right in LTR, from the left in RTL.
/// Header action buttons, row remove buttons and dialog
/// primary/secondary pairs are trailing-anchored.
pub fn trailing(container: MRect, inset: f32, y: f32, w: f32, h: f32, rtl: bool) -> MRect {
    let x = if rtl {
        container.x + inset
    } else {
        container.right() - inset - w
    };
    MRect::new(x, y, w, h)
}

/// The `index`-th rect in a flow that starts at the leading
/// edge: `cursor` is the logical distance already consumed
/// from the leading edge (the caller advances it by width +
/// gap, exactly as the old left-to-right chip rows did).
/// Filter chips, editor swatches and reader tools flow this
/// way, so their logical order reads right-to-left in RTL.
pub fn flow(container: MRect, cursor: f32, y: f32, w: f32, h: f32, rtl: bool) -> MRect {
    leading(container, cursor, y, w, h, rtl)
}

/// Where start-aligned text anchors inside `container`:
/// the x to draw from in LTR, the right edge to draw
/// right-aligned to in RTL, plus which alignment to use.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TextAnchor {
    pub x: f32,
    pub align_right: bool,
}

/// Start-aligned text `inset` from the leading edge.
pub fn text_start(container: MRect, inset: f32, rtl: bool) -> TextAnchor {
    if rtl {
        TextAnchor {
            x: container.right() - inset,
            align_right: true,
        }
    } else {
        TextAnchor {
            x: container.x + inset,
            align_right: false,
        }
    }
}

/// End-aligned text `inset` from the trailing edge (meta
/// columns, counts): right-aligned in LTR, left-aligned in
/// RTL, mirroring with the row it belongs to.
pub fn text_end(container: MRect, inset: f32, rtl: bool) -> TextAnchor {
    if rtl {
        TextAnchor {
            x: container.x + inset,
            align_right: false,
        }
    } else {
        TextAnchor {
            x: container.right() - inset,
            align_right: true,
        }
    }
}

/// Center x of a leading-edge icon `inset` from the edge
/// (row globes, search magnifiers, dialog icons).
pub fn leading_icon_cx(container: MRect, inset: f32, rtl: bool) -> f32 {
    if rtl {
        container.right() - inset
    } else {
        container.x + inset
    }
}

/// Logical layout of one internal-page list row: leading
/// icon, start-aligned title/subtitle block, and the
/// trailing meta column. `reserve_trailing` is the width
/// kept clear at the trailing edge for row buttons, so long
/// titles never paint under them in either direction.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RowLayout {
    pub icon_cx: f32,
    pub title: TextAnchor,
    pub meta: TextAnchor,
    /// Width available to title/subtitle text.
    pub text_w: f32,
}

pub fn row_layout(row: MRect, reserve_trailing: f32, rtl: bool) -> RowLayout {
    RowLayout {
        icon_cx: leading_icon_cx(row, 24.0, rtl),
        title: text_start(row, 44.0, rtl),
        meta: text_end(row, 52.0, rtl),
        text_w: (row.w - reserve_trailing).max(40.0),
    }
}

/// Logical layout of the find bar. In LTR the bar hugs the
/// trailing (right) edge below the chrome; in RTL it hugs
/// the left, the magnifier and query move to the right end,
/// and the toggle chips / prev / next / close buttons read
/// in logical order from the left. Prev/next chevrons stay
/// up/down (find direction is vertical in both locales).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FindBarLayout {
    pub bar: MRect,
    pub icon_cx: f32,
    pub query: TextAnchor,
    pub count: TextAnchor,
    /// Match-case then whole-word chips, logical order.
    pub chips: [MRect; 2],
    pub prev: MRect,
    pub next: MRect,
    pub close: MRect,
}

pub fn find_bar_layout(window_w: f32, top: f32, rtl: bool) -> FindBarLayout {
    // Logical (LTR) placement, mirrored as one unit in RTL.
    let bar_w = 548.0f32.min((window_w - 32.0).max(320.0));
    let logical = MRect::new(window_w - 16.0 - bar_w, top, bar_w, 48.0);
    let window = MRect::new(0.0, 0.0, window_w, 0.0);
    let bar = logical.mirrored_in(window, rtl);
    let cy = bar.center_y();
    // Inside the bar everything is leading/trailing logical:
    // icon + query at the leading end, count after the query,
    // then chips, prev, next, close toward the trailing end.
    let chip_y = cy - 15.0;
    let close = trailing(bar, 10.0, chip_y, 30.0, 30.0, rtl);
    let next = trailing(bar, 44.0, chip_y, 30.0, 30.0, rtl);
    let prev = trailing(bar, 78.0, chip_y, 30.0, 30.0, rtl);
    let chip_word = trailing(bar, 116.0, chip_y, 52.0, 30.0, rtl);
    let chip_case = trailing(bar, 174.0, chip_y, 52.0, 30.0, rtl);
    FindBarLayout {
        bar,
        icon_cx: leading_icon_cx(bar, 22.0, rtl),
        query: text_start(bar, 40.0, rtl),
        count: text_start(bar, 244.0, rtl),
        chips: [chip_case, chip_word],
        prev,
        next,
        close,
    }
}

/// Primary/secondary dialog buttons: primary at the trailing
/// edge, secondary beside it toward the leading edge. In RTL
/// the pair mirrors to the left, primary leftmost -- the
/// Windows/Edge RTL convention.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DialogButtons {
    pub primary: MRect,
    pub secondary: MRect,
}

pub fn dialog_buttons(panel: MRect, rtl: bool) -> DialogButtons {
    let y = panel.bottom() - 60.0;
    DialogButtons {
        primary: trailing(panel, 16.0, y, 112.0, 38.0, rtl),
        secondary: trailing(panel, 140.0, y, 112.0, 38.0, rtl),
    }
}

/// Toggle-switch knob center x: on = toward the trailing
/// edge of the track in LTR; mirrored in RTL so "on" still
/// points in the reading direction.
pub fn toggle_knob_cx(track: MRect, on: bool, rtl: bool) -> f32 {
    let toward_trailing = on != rtl;
    if toward_trailing {
        track.right() - 13.0
    } else {
        track.x + 13.0
    }
}

/// Segment `index` of `count` inside a segmented control:
/// logical order runs leading-to-trailing, so segment 0 is
/// leftmost in LTR and rightmost in RTL.
pub fn segment_rect(track: MRect, index: usize, count: usize, rtl: bool) -> MRect {
    let count = count.max(1);
    let seg_w = track.w / count as f32;
    flow(track, index as f32 * seg_w, track.y, seg_w, track.h, rtl)
}

/// Logical layout of the start page body (Leap-19). Hero mark
/// and title sit at the leading edge, the search pill flows
/// from it, shortcut tiles flow leading-to-trailing (first
/// tile rightmost in RTL), and the two status cards swap
/// sides so Engine stays leading and Privacy trailing.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StartLayout {
    pub hero_mark_cx: f32,
    pub hero_title: TextAnchor,
    pub hero_subtitle: TextAnchor,
    pub search_pill: MRect,
    pub search_icon_cx: f32,
    pub search_hint: TextAnchor,
    pub shortcuts_title: TextAnchor,
    pub engine_card: MRect,
    pub privacy_card: MRect,
}
pub fn start_layout(col: MRect, hero: MRect, cards_y: f32, rtl: bool) -> StartLayout {
    let pill_w = (hero.w - 200.0).min(620.0).max(120.0);
    let pill = leading(hero, 168.0, hero.y + 112.0, pill_w, 40.0, rtl);
    let card_w = (col.w - 14.0) / 2.0;
    StartLayout {
        hero_mark_cx: leading_icon_cx(hero, 84.0, rtl),
        hero_title: text_start(hero, 168.0, rtl),
        hero_subtitle: text_start(hero, 170.0, rtl),
        search_pill: pill,
        search_icon_cx: leading_icon_cx(pill, 24.0, rtl),
        search_hint: text_start(pill, 44.0, rtl),
        shortcuts_title: text_start(col, 0.0, rtl),
        engine_card: leading(col, 0.0, cards_y, card_w, 132.0, rtl),
        privacy_card: trailing(col, 0.0, cards_y, card_w, 132.0, rtl),
    }
}
/// Shortcut tile `index` of `count` in the start-page row.
pub fn start_tile(col: MRect, index: usize, count: usize, y: f32, rtl: bool) -> MRect {
    let count = count.max(1);
    let tile_w = (col.w - (count - 1) as f32 * 14.0) / count as f32;
    flow(col, index as f32 * (tile_w + 14.0), y, tile_w, 104.0, rtl)
}
/// Inside one start status card: leading icon, start-aligned
/// heading/body, leading action button.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StatusCardLayout {
    pub icon_cx: f32,
    pub heading: TextAnchor,
    pub body: TextAnchor,
    pub button: MRect,
}
pub fn status_card_layout(card: MRect, rtl: bool) -> StatusCardLayout {
    StatusCardLayout {
        icon_cx: leading_icon_cx(card, 26.0, rtl),
        heading: text_start(card, 46.0, rtl),
        body: text_start(card, 18.0, rtl),
        button: leading(card, 18.0, card.bottom() - 44.0, 168.0, 32.0, rtl),
    }
}

/// About body (Leap-19): the mark/title stay centered (a
/// direction-neutral identity block, as in Edge/Chrome), but
/// the version line and feature body are start-aligned --
/// left in LTR, right in RTL -- instead of centered English.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AboutLayout {
    pub mark_cx: f32,
    pub title_cx: f32,
    pub version: TextAnchor,
    pub body: TextAnchor,
    pub body_w: f32,
}
pub fn about_layout(card: MRect, rtl: bool) -> AboutLayout {
    AboutLayout {
        mark_cx: card.center_x(),
        title_cx: card.center_x(),
        version: text_start(card, 48.0, rtl),
        body: text_start(card, 48.0, rtl),
        body_w: (card.w - 96.0).max(80.0),
    }
}

/// Print panel (Leap-19): preview sheet is leading, settings
/// column trailing; they swap in RTL. Labels/range text are
/// start-aligned, scale minus/value/plus flow in logical
/// order, Save (primary) is trailing with Cancel beside it
/// toward the leading edge. The preview *page* content is
/// document content and is never mirrored.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PrintLayout {
    pub title: TextAnchor,
    pub note: TextAnchor,
    pub sheet: MRect,
    pub settings: MRect,
    pub page_note: TextAnchor,
    pub save: MRect,
    pub cancel: MRect,
}
pub fn print_layout(panel: MRect, rtl: bool) -> PrintLayout {
    let sheet = leading(panel, 28.0, panel.y + 88.0, 500.0, 452.0, rtl);
    let settings = trailing(panel, 28.0, panel.y + 88.0, 336.0, 452.0, rtl);
    // Buttons live in the settings column foot: primary at
    // its trailing edge, cancel toward leading (LTR keeps
    // the old save-left/cancel-right geometry exactly:
    // save inset 0 from leading = 196 wide, cancel flush
    // trailing; RTL mirrors the pair as one unit).
    let by = panel.bottom() - 64.0;
    let save = leading(settings, 0.0, by, 196.0, 44.0, rtl);
    let cancel = trailing(settings, 0.0, by, 124.0, 44.0, rtl);
    PrintLayout {
        title: text_start(panel, 28.0, rtl),
        note: text_start(panel, 28.0, rtl),
        sheet,
        settings,
        page_note: text_start(panel, 28.0, rtl),
        save,
        cancel,
    }
}
/// Scale stepper inside the print settings column: minus,
/// value, plus in logical order.
pub fn print_scale_buttons(settings: MRect, y: f32, rtl: bool) -> (MRect, MRect) {
    (
        flow(settings, 0.0, y, 64.0, 40.0, rtl),
        trailing(settings, 0.0, y, 64.0, 40.0, rtl),
    )
}

/// Autofill panel (Leap-19): sheet hugs the trailing edge
/// (right in LTR, left in RTL); header mark/title, section
/// labels, row dots/labels and notes are leading/start,
/// row values are end-aligned, never-stored chips flow in
/// logical order, Done is trailing.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AutofillLayout {
    pub panel: MRect,
    pub mark_cx: f32,
    pub title: TextAnchor,
    pub preview: TextAnchor,
    pub section: TextAnchor,
    pub done: MRect,
}
pub fn autofill_layout(window_w: f32, top: f32, height: f32, rtl: bool) -> AutofillLayout {
    let window = MRect::new(0.0, 0.0, window_w, 0.0);
    let panel = trailing(window, 32.0, top, 430.0, height, rtl);
    AutofillLayout {
        panel,
        mark_cx: leading_icon_cx(panel, 38.0, rtl),
        title: text_start(panel, 66.0, rtl),
        preview: text_start(panel, 66.0, rtl),
        section: text_start(panel, 28.0, rtl),
        done: trailing(panel, 28.0, panel.bottom() - 56.0, 112.0, 38.0, rtl),
    }
}
/// One autofill profile row: status dot + label leading,
/// value end-aligned.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AutofillRowLayout {
    pub dot_cx: f32,
    pub label: TextAnchor,
    pub value: TextAnchor,
}
pub fn autofill_row_layout(row: MRect, rtl: bool) -> AutofillRowLayout {
    AutofillRowLayout {
        dot_cx: leading_icon_cx(row, 16.0, rtl),
        label: text_start(row, 32.0, rtl),
        value: text_end(row, 14.0, rtl),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col() -> MRect {
        MRect::new(180.0, 100.0, 920.0, 600.0)
    }

    #[test]
    fn ltr_is_identity_and_rtl_mirrors() {
        let c = col();
        // Header button: 170 wide, flush trailing (old code:
        // col.right() - 170).
        assert_eq!(trailing(c, 0.0, 130.0, 170.0, 36.0, false).x, 930.0);
        assert_eq!(trailing(c, 0.0, 130.0, 170.0, 36.0, true).x, 180.0);
        // Leading title text.
        assert_eq!(
            text_start(c, 0.0, false),
            TextAnchor {
                x: 180.0,
                align_right: false
            }
        );
        assert_eq!(
            text_start(c, 0.0, true),
            TextAnchor {
                x: 1100.0,
                align_right: true
            }
        );
        // Mirroring twice returns the original rect.
        let r = MRect::new(200.0, 10.0, 50.0, 20.0);
        assert_eq!(r.mirrored_in(c, true).mirrored_in(c, true), r);
        assert_eq!(r.mirrored_in(c, false), r);
    }

    #[test]
    fn row_layout_mirrors_icon_title_and_meta() {
        let row = MRect::new(186.0, 300.0, 908.0, 56.0);
        let ltr = row_layout(row, 260.0, false);
        assert_eq!(ltr.icon_cx, 210.0);
        assert_eq!(ltr.title.x, 230.0);
        assert!(!ltr.title.align_right);
        assert_eq!(ltr.meta.x, row.right() - 52.0);
        assert!(ltr.meta.align_right);
        let rtl = row_layout(row, 260.0, true);
        assert_eq!(rtl.icon_cx, row.right() - 24.0);
        assert_eq!(rtl.title.x, row.right() - 44.0);
        assert!(rtl.title.align_right);
        assert_eq!(rtl.meta.x, row.x + 52.0);
        assert!(!rtl.meta.align_right);
        assert_eq!(ltr.text_w, rtl.text_w);
    }

    #[test]
    fn find_bar_mirrors_as_a_unit() {
        let ltr = find_bar_layout(1280.0, 142.0, false);
        assert_eq!(ltr.bar.x, 1280.0 - 16.0 - 548.0);
        assert!(ltr.icon_cx < ltr.query.x);
        assert!(ltr.chips[0].x < ltr.chips[1].x);
        assert!(ltr.chips[1].x < ltr.prev.x);
        assert!(ltr.prev.x < ltr.next.x && ltr.next.x < ltr.close.x);
        let rtl = find_bar_layout(1280.0, 142.0, true);
        assert_eq!(rtl.bar.x, 16.0);
        // Icon/query at the right (leading) end, close at the
        // left (trailing) end, logical order preserved.
        assert!(rtl.icon_cx > rtl.query.x - 1.0);
        assert!(rtl.chips[0].x > rtl.chips[1].x);
        assert!(rtl.chips[1].x > rtl.prev.x);
        assert!(rtl.prev.x > rtl.next.x && rtl.next.x > rtl.close.x);
        // Nothing escapes the bar in either direction.
        for layout in [ltr, rtl] {
            for r in [
                layout.chips[0],
                layout.chips[1],
                layout.prev,
                layout.next,
                layout.close,
            ] {
                assert!(r.x >= layout.bar.x && r.right() <= layout.bar.right());
            }
        }
        // Narrow windows shrink the bar instead of overflowing.
        let narrow = find_bar_layout(700.0, 142.0, true);
        assert!(narrow.bar.x >= 16.0 && narrow.bar.right() <= 700.0 - 16.0 + 548.0);
        assert!(narrow.bar.w <= 700.0 - 32.0);
    }

    #[test]
    fn dialog_buttons_and_flow_mirror() {
        let panel = MRect::new(400.0, 150.0, 480.0, 508.0);
        let ltr = dialog_buttons(panel, false);
        assert_eq!(ltr.primary.x, panel.right() - 128.0);
        assert_eq!(ltr.secondary.x, panel.right() - 252.0);
        let rtl = dialog_buttons(panel, true);
        assert_eq!(rtl.primary.x, panel.x + 16.0);
        assert_eq!(rtl.secondary.x, panel.x + 140.0);
        // Chips flow from the leading edge.
        let c = col();
        assert_eq!(flow(c, 0.0, 0.0, 80.0, 32.0, false).x, c.x);
        assert_eq!(flow(c, 0.0, 0.0, 80.0, 32.0, true).x, c.right() - 80.0);
        assert_eq!(flow(c, 88.0, 0.0, 80.0, 32.0, true).x, c.right() - 168.0);
    }

    #[test]
    fn toggle_and_segments_follow_reading_direction() {
        let track = MRect::new(1000.0, 0.0, 48.0, 24.0);
        assert_eq!(toggle_knob_cx(track, true, false), track.right() - 13.0);
        assert_eq!(toggle_knob_cx(track, false, false), track.x + 13.0);
        assert_eq!(toggle_knob_cx(track, true, true), track.x + 13.0);
        assert_eq!(toggle_knob_cx(track, false, true), track.right() - 13.0);
        let seg = MRect::new(700.0, 0.0, 332.0, 36.0);
        assert!(segment_rect(seg, 0, 3, false).x < segment_rect(seg, 2, 3, false).x);
        assert!(segment_rect(seg, 0, 3, true).x > segment_rect(seg, 2, 3, true).x);
        assert_eq!(segment_rect(seg, 0, 3, true).right(), seg.right());
    }
    #[test]
    fn leap19_start_about_print_autofill_mirror() {
        let col = MRect::new(150.0, 100.0, 980.0, 700.0);
        let hero = MRect::new(150.0, 128.0, 980.0, 168.0);
        let ltr = start_layout(col, hero, 600.0, false);
        assert_eq!(ltr.hero_mark_cx, 234.0);
        assert_eq!(ltr.search_pill.x, 318.0);
        assert_eq!(ltr.engine_card.x, 150.0);
        assert!(ltr.privacy_card.x > ltr.engine_card.x);
        let rtl = start_layout(col, hero, 600.0, true);
        assert_eq!(rtl.hero_mark_cx, hero.right() - 84.0);
        assert_eq!(rtl.search_pill.right(), hero.right() - 168.0);
        assert!(rtl.hero_title.align_right && rtl.shortcuts_title.align_right);
        assert!(rtl.engine_card.x > rtl.privacy_card.x);
        assert_eq!(rtl.engine_card.right(), col.right());
        // Tiles: first tile leading (rightmost in RTL).
        assert!(start_tile(col, 0, 6, 0.0, false).x < start_tile(col, 5, 6, 0.0, false).x);
        assert!(start_tile(col, 0, 6, 0.0, true).x > start_tile(col, 5, 6, 0.0, true).x);
        assert_eq!(start_tile(col, 0, 6, 0.0, true).right(), col.right());
        let card = status_card_layout(rtl.engine_card, true);
        assert!(card.heading.align_right && card.body.align_right);
        assert_eq!(card.button.right(), rtl.engine_card.right() - 18.0);

        let about_card = MRect::new(260.0, 150.0, 760.0, 440.0);
        let a_ltr = about_layout(about_card, false);
        let a_rtl = about_layout(about_card, true);
        assert_eq!(a_ltr.mark_cx, a_rtl.mark_cx);
        assert_eq!(a_ltr.body.x, 308.0);
        assert!(!a_ltr.body.align_right);
        assert_eq!(a_rtl.body.x, about_card.right() - 48.0);
        assert!(a_rtl.body.align_right && a_rtl.version.align_right);

        let panel = MRect::new(180.0, 100.0, 920.0, 600.0);
        let p_ltr = print_layout(panel, false);
        assert_eq!(p_ltr.sheet.x, 208.0);
        assert_eq!(p_ltr.settings.x, 180.0 + 556.0);
        assert_eq!(p_ltr.save.x, p_ltr.settings.x);
        assert_eq!(p_ltr.cancel.right(), p_ltr.settings.right());
        let p_rtl = print_layout(panel, true);
        assert_eq!(p_rtl.sheet.right(), panel.right() - 28.0);
        assert_eq!(p_rtl.settings.x, panel.x + 28.0);
        assert!(p_rtl.title.align_right && p_rtl.page_note.align_right);
        assert_eq!(p_rtl.save.right(), p_rtl.settings.right());
        assert_eq!(p_rtl.cancel.x, p_rtl.settings.x);
        assert!(p_rtl.cancel.right() < p_rtl.save.x);
        let (minus, plus) = print_scale_buttons(p_rtl.settings, 0.0, true);
        assert!(minus.x > plus.x);
        assert_eq!(minus.right(), p_rtl.settings.right());

        let af_ltr = autofill_layout(1280.0, 114.0, 584.0, false);
        assert_eq!(af_ltr.panel.x, 1280.0 - 462.0);
        assert_eq!(af_ltr.done.right(), af_ltr.panel.right() - 28.0);
        let af_rtl = autofill_layout(1280.0, 114.0, 584.0, true);
        assert_eq!(af_rtl.panel.x, 32.0);
        assert_eq!(af_rtl.mark_cx, af_rtl.panel.right() - 38.0);
        assert!(af_rtl.title.align_right && af_rtl.section.align_right);
        assert_eq!(af_rtl.done.x, af_rtl.panel.x + 28.0);
        let row = MRect::new(52.0, 0.0, 390.0, 44.0);
        let r_rtl = autofill_row_layout(row, true);
        assert_eq!(r_rtl.dot_cx, row.right() - 16.0);
        assert!(r_rtl.label.align_right);
        assert_eq!(r_rtl.value.x, row.x + 14.0);
        assert!(!r_rtl.value.align_right);
    }
}
