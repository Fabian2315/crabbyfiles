//! Headless frame-cost benchmark for a representative suite-app
//! frame: wallpaper background, title/status bars, sidebar panel,
//! cards, list rows, buttons and text at window size, per theme.
//! Also isolates background-only, fresh-framebuffer allocation and
//! the present-time full-frame copy the Windows backend performs.
//! Run: cargo run --release -p crabby-suite-ui --example frame_bench
use std::time::Instant;

use crabby_suite_ui::chrome::{self, Btn, Hits, Text};
use foundation::{Point, Rect};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

fn frame(text: &Text, fb: &mut Framebuffer, w: f32, h: f32, kind: ThemeKind, hover: Point) {
    let pal = chrome::palette(kind);
    let glass = kind == ThemeKind::Glass;
    let mut hits = Hits::default();
    let mut p = Painter::new(fb);
    chrome::draw_background(&mut p, w, h, kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Notes",
        "Notes and lists",
        kind,
        &pal,
        &mut hits,
    );
    chrome::panel(
        &mut p,
        Rect::new(0.0, 56.0, 260.0, h - 88.0),
        pal.sidebar,
        glass,
    );
    for i in 0..14 {
        let y = 76.0 + i as f32 * 44.0;
        let r = Rect::new(12.0, y, 236.0, 38.0);
        chrome::list_row(&mut p, r, &pal, r.contains(hover), i == 2);
        text.draw(
            &mut p,
            "Shopping list and errands",
            24.0,
            y + 24.0,
            13.0,
            pal.on_chrome,
        );
    }
    for row in 0..4 {
        for col in 0..3 {
            let x = 284.0 + col as f32 * ((w - 308.0) / 3.0);
            let y = 76.0 + row as f32 * 150.0;
            let r = Rect::new(x, y, (w - 332.0) / 3.0, 134.0);
            chrome::card(&mut p, r, &pal, glass);
            text.draw_bold(
                &mut p,
                "Weekly planning notes",
                x + 16.0,
                y + 32.0,
                14.5,
                pal.ink,
            );
            text.draw(
                &mut p,
                "Review the draft, reply to Sam,",
                x + 16.0,
                y + 58.0,
                13.0,
                pal.muted,
            );
            text.draw(
                &mut p,
                "and book the train for Friday.",
                x + 16.0,
                y + 78.0,
                13.0,
                pal.muted,
            );
            chrome::button(
                text,
                &mut p,
                Rect::new(x + 16.0, y + 92.0, 96.0, 32.0),
                "Open",
                Btn::Accent,
                &pal,
                false,
                13.0,
            );
            chrome::button(
                text,
                &mut p,
                Rect::new(x + 122.0, y + 92.0, 96.0, 32.0),
                "Share",
                Btn::Normal,
                &pal,
                true,
                13.0,
            );
        }
    }
    chrome::draw_statusbar(text, &mut p, w, h, "Ready", "12 notes", kind, &pal);
}

fn bench(label: &str, iters: u32, mut f: impl FnMut()) {
    f(); // warm caches
    let t = Instant::now();
    for _ in 0..iters {
        f();
    }
    let ms = t.elapsed().as_secs_f64() * 1000.0 / iters as f64;
    println!("{label:<52} {ms:8.3} ms/frame  ({:.1} fps)", 1000.0 / ms);
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

fn breakdown(text: &Text) {
    let (w, h) = (1280u32, 820u32);
    let kind = ThemeKind::Light;
    let pal = chrome::palette(kind);
    let mut fb = Framebuffer::new(w, h);
    bench("bd: wallpaper only", 12, || {
        let tok = crabby_suite_ui::os::tokens(kind, pal.accent);
        let mut p = Painter::new(&mut fb);
        crabby_suite_ui::os::draw_wallpaper(
            &mut p,
            Rect::new(0.0, 0.0, w as f32, h as f32),
            &tok,
            "ocean",
        );
    });
    bench("bd: calm wash fill_rect translucent full", 12, || {
        let mut p = Painter::new(&mut fb);
        p.fill_rect(
            Rect::new(0.0, 0.0, w as f32, h as f32),
            pal.bg.with_alpha(150),
        );
    });
    bench("bd: titlebar", 12, || {
        let mut hits = Hits::default();
        let mut p = Painter::new(&mut fb);
        chrome::draw_titlebar(
            text,
            &mut p,
            w as f32,
            "Crabby Notes",
            "Notes",
            kind,
            &pal,
            &mut hits,
        );
    });
    bench("bd: 12 cards (shadow+gradient+border)", 12, || {
        let mut p = Painter::new(&mut fb);
        for i in 0..12 {
            chrome::card(
                &mut p,
                Rect::new(
                    284.0 + (i % 3) as f32 * 320.0,
                    76.0 + (i / 3) as f32 * 150.0,
                    300.0,
                    134.0,
                ),
                &pal,
                false,
            );
        }
    });
    bench("bd: 12 shadows only", 12, || {
        let mut p = Painter::new(&mut fb);
        for i in 0..12 {
            p.shadow(
                Rect::new(
                    284.0 + (i % 3) as f32 * 320.0,
                    76.0 + (i / 3) as f32 * 150.0,
                    300.0,
                    134.0,
                ),
                12.0,
                Point::new(0.0, 3.0),
                10.0,
                foundation::Color::BLACK.with_alpha(26),
            );
        }
    });
    bench("bd: 12 gradients only", 12, || {
        let mut p = Painter::new(&mut fb);
        for i in 0..12 {
            p.rounded_rect_gradient(
                Rect::new(
                    284.0 + (i % 3) as f32 * 320.0,
                    76.0 + (i / 3) as f32 * 150.0,
                    300.0,
                    134.0,
                ),
                12.0,
                pal.card_top,
                pal.card,
            );
        }
    });
    bench("bd: 12 borders only", 12, || {
        let mut p = Painter::new(&mut fb);
        for i in 0..12 {
            p.border(
                Rect::new(
                    284.0 + (i % 3) as f32 * 320.0,
                    76.0 + (i / 3) as f32 * 150.0,
                    300.0,
                    134.0,
                ),
                12.0,
                1.0,
                pal.border,
            );
        }
    });
    bench("bd: 24 buttons", 12, || {
        let mut p = Painter::new(&mut fb);
        for i in 0..24 {
            chrome::button(
                text,
                &mut p,
                Rect::new(
                    300.0 + (i % 6) as f32 * 120.0,
                    100.0 + (i / 6) as f32 * 60.0,
                    96.0,
                    32.0,
                ),
                "Open",
                Btn::Accent,
                &pal,
                false,
                13.0,
            );
        }
    });
    bench("bd: text 50 lines", 12, || {
        let mut p = Painter::new(&mut fb);
        for i in 0..50 {
            text.draw(
                &mut p,
                "Review the draft, reply to Sam,",
                300.0,
                100.0 + i as f32 * 14.0,
                13.0,
                pal.ink,
            );
        }
    });
    bench("bd: sidebar panel+14 rows+text", 12, || {
        let mut p = Painter::new(&mut fb);
        chrome::panel(
            &mut p,
            Rect::new(0.0, 56.0, 260.0, h as f32 - 88.0),
            pal.sidebar,
            false,
        );
        for i in 0..14 {
            let y = 76.0 + i as f32 * 44.0;
            chrome::list_row(
                &mut p,
                Rect::new(12.0, y, 236.0, 38.0),
                &pal,
                i == 3,
                i == 2,
            );
            text.draw(
                &mut p,
                "Shopping list and errands",
                24.0,
                y + 24.0,
                13.0,
                pal.on_chrome,
            );
        }
    });
    bench("bd: 3 soft glows (24 circles)", 12, || {
        let mut p = Painter::new(&mut fb);
        for g in 0..3 {
            for i in (1..=8).rev() {
                let t = i as f32 / 8.0;
                p.circle(
                    Point::new(600.0 + g as f32 * 100.0, 400.0),
                    384.0 * t,
                    foundation::Color::WHITE.with_alpha(20),
                );
            }
        }
    });
    bench("bd: 2 ribbon polygons", 12, || {
        let mut p = Painter::new(&mut fb);
        p.polygon(
            &[
                Point::new(384.0, 820.0),
                Point::new(998.0, 0.0),
                Point::new(1203.0, 0.0),
                Point::new(665.0, 820.0),
            ],
            foundation::Color::WHITE.with_alpha(34),
        );
        p.polygon(
            &[
                Point::new(665.0, 820.0),
                Point::new(1228.0, 0.0),
                Point::new(1280.0, 0.0),
                Point::new(844.0, 820.0),
            ],
            foundation::Color::WHITE.with_alpha(14),
        );
    });
    std::hint::black_box(fb.checksum());
}

fn main() {
    if std::env::var_os("BREAKDOWN").is_some() {
        breakdown(&Text::load());
        return;
    }
    let text = Text::load();
    for (w, h) in [(1280u32, 820u32), (1920, 1080)] {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let mut fb = Framebuffer::new(w, h);
            let mut n = 0u32;
            bench(&format!("frame {w}x{h} {kind:?} (reused fb)"), 12, || {
                n += 1;
                frame(
                    &text,
                    &mut fb,
                    w as f32,
                    h as f32,
                    kind,
                    Point::new(100.0 + (n % 50) as f32, 200.0),
                );
            });
            std::hint::black_box(fb.checksum());
        }
        // Background only (wallpaper + calm wash).
        let mut fb = Framebuffer::new(w, h);
        bench(&format!("background only {w}x{h} Light"), 12, || {
            let pal = chrome::palette(ThemeKind::Light);
            let mut p = Painter::new(&mut fb);
            chrome::draw_background(&mut p, w as f32, h as f32, ThemeKind::Light, &pal);
        });
        std::hint::black_box(fb.checksum());
        // Fresh framebuffer allocation+zeroing per frame (app pattern).
        bench(
            &format!("Framebuffer::new {w}x{h} (alloc+zero)"),
            50,
            || {
                let fb = Framebuffer::new(w, h);
                std::hint::black_box(fb.pixels().len());
            },
        );
        // Present-time retained-frame copy (Windows present_region).
        let src = vec![0xff112233u32; (w * h) as usize];
        let mut dst: Vec<u32> = Vec::new();
        bench(&format!("present retained copy {w}x{h}"), 50, || {
            dst.clear();
            dst.extend_from_slice(&src);
            std::hint::black_box(dst.len());
        });
    }
}
