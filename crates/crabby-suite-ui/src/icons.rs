//! Per-app vector icons for the Crabby suite: one drawn glyph per
//! app on a category-tinted rounded square (navy / crab / paper
//! family), shared by the launcher, shell and any app that lists
//! suite apps. Never an emoji, never an image file at runtime;
//! [`svg_icon`] renders the same glyph+tint as a standalone SVG
//! for installers, `.desktop` files and the website (generated
//! copies live in `assets/icons/suite/`, see its README).
//!
//! This module is the single home of the glyph set that used to
//! live only in `crabby-launcher`'s `main.rs`/`registry.rs`;
//! the launcher re-exports [`IconGlyph`] so its public API is
//! unchanged. [`SUITE_ICONS`] is cross-checked against the
//! launcher registry by a launcher test, so a new suite app
//! cannot ship without an icon (or with a duplicate one).

use foundation::{Color, Point, Rect};
use render::Painter;

use crate::chrome::{self, Text};

/// Vector icon glyph drawn by the GUI (never an emoji, never an
/// image file). Suite apps pick a glyph; discovered apps fall
/// back to their initial letter unless a glyph matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IconGlyph {
    Crab,
    Folder,
    Gauge,
    Terminal,
    Pencil,
    Image,
    Globe,
    Mail,
    Calendar,
    Note,
    Play,
    Document,
    Office,
    Archive,
    Backup,
    Store,
    Chip,
    Disk,
    List,
    Gear,
    Shield,
    Wrench,
    Calculator,
    Clock,
    Palette,
    Clipboard,
    Widgets,
    Sliders,
    Search,
    Windows,
    Pin,
    Grid,
    Firewall,
    Bell,
    Lock,
    Login,
    Generic,
}

impl IconGlyph {
    pub const ALL: [IconGlyph; 37] = [
        IconGlyph::Crab,
        IconGlyph::Folder,
        IconGlyph::Gauge,
        IconGlyph::Terminal,
        IconGlyph::Pencil,
        IconGlyph::Image,
        IconGlyph::Globe,
        IconGlyph::Mail,
        IconGlyph::Calendar,
        IconGlyph::Note,
        IconGlyph::Play,
        IconGlyph::Document,
        IconGlyph::Office,
        IconGlyph::Archive,
        IconGlyph::Backup,
        IconGlyph::Store,
        IconGlyph::Chip,
        IconGlyph::Disk,
        IconGlyph::List,
        IconGlyph::Gear,
        IconGlyph::Shield,
        IconGlyph::Wrench,
        IconGlyph::Calculator,
        IconGlyph::Clock,
        IconGlyph::Palette,
        IconGlyph::Clipboard,
        IconGlyph::Widgets,
        IconGlyph::Sliders,
        IconGlyph::Search,
        IconGlyph::Windows,
        IconGlyph::Pin,
        IconGlyph::Grid,
        IconGlyph::Firewall,
        IconGlyph::Bell,
        IconGlyph::Lock,
        IconGlyph::Login,
        IconGlyph::Generic,
    ];

    /// Stable slug (`"folder"`, `"task-manager"` style names are
    /// app slugs; glyph slugs are single words).
    pub fn name(self) -> &'static str {
        match self {
            IconGlyph::Crab => "crab",
            IconGlyph::Folder => "folder",
            IconGlyph::Gauge => "gauge",
            IconGlyph::Terminal => "terminal",
            IconGlyph::Pencil => "pencil",
            IconGlyph::Image => "image",
            IconGlyph::Globe => "globe",
            IconGlyph::Mail => "mail",
            IconGlyph::Calendar => "calendar",
            IconGlyph::Note => "note",
            IconGlyph::Play => "play",
            IconGlyph::Document => "document",
            IconGlyph::Office => "office",
            IconGlyph::Archive => "archive",
            IconGlyph::Backup => "backup",
            IconGlyph::Store => "store",
            IconGlyph::Chip => "chip",
            IconGlyph::Disk => "disk",
            IconGlyph::List => "list",
            IconGlyph::Gear => "gear",
            IconGlyph::Shield => "shield",
            IconGlyph::Wrench => "wrench",
            IconGlyph::Calculator => "calculator",
            IconGlyph::Clock => "clock",
            IconGlyph::Palette => "palette",
            IconGlyph::Clipboard => "clipboard",
            IconGlyph::Widgets => "widgets",
            IconGlyph::Sliders => "sliders",
            IconGlyph::Search => "search",
            IconGlyph::Windows => "windows",
            IconGlyph::Pin => "pin",
            IconGlyph::Grid => "grid",
            IconGlyph::Firewall => "firewall",
            IconGlyph::Bell => "bell",
            IconGlyph::Lock => "lock",
            IconGlyph::Login => "login",
            IconGlyph::Generic => "generic",
        }
    }

    pub fn from_name(s: &str) -> IconGlyph {
        // Exact slug only: a padded/case-folded second spelling
        // is not the canonical name a manifest/catalog wrote.
        IconGlyph::ALL
            .into_iter()
            .find(|g| g.name() == s)
            .unwrap_or(IconGlyph::Generic)
    }
}

/// Category tint (0xRRGGBB) for an app tile, by launcher category
/// label. Unknown labels get the neutral slate used for
/// discovered apps.
pub fn category_tint(category_label: &str) -> u32 {
    match category_label {
        "Productivity" => 0x2e6fb8,
        "Internet" => 0x1f9d8a,
        "Media" => 0x8a4fb8,
        "Graphics" => 0xd14f7a,
        "Files" => 0xe8a33d,
        "System" => 0x3d5a80,
        "Security" => 0x1f7a4d,
        "Utilities" => 0x5d6b7a,
        "Development" => 0x243b53,
        _ => 0x7d90a6,
    }
}

/// Neutral tint for discovered (non-suite) apps.
pub const DISCOVERED_TINT: u32 = 0x5d6b7a;

/// One suite app's icon assignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteIcon {
    pub slug: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub glyph: IconGlyph,
}

impl SuiteIcon {
    pub fn tint(self) -> u32 {
        category_tint(self.category)
    }
    /// Generated SVG file name under `assets/icons/suite/`.
    pub fn file_name(self) -> String {
        format!("crabby-{}.svg", self.slug)
    }
}

/// The suite catalog's icons, in launcher catalog order. Every
/// (glyph, tint) pair is distinct so no two suite apps share an
/// identical tile.
pub const SUITE_ICONS: &[SuiteIcon] = &[
    SuiteIcon {
        slug: "files",
        name: "CrabbyFiles",
        category: "Files",
        glyph: IconGlyph::Folder,
    },
    SuiteIcon {
        slug: "task-manager",
        name: "Task Manager",
        category: "System",
        glyph: IconGlyph::Gauge,
    },
    SuiteIcon {
        slug: "terminal",
        name: "Terminal",
        category: "System",
        glyph: IconGlyph::Terminal,
    },
    SuiteIcon {
        slug: "text-editor",
        name: "Text Editor",
        category: "Productivity",
        glyph: IconGlyph::Pencil,
    },
    SuiteIcon {
        slug: "image-viewer",
        name: "Image Viewer",
        category: "Graphics",
        glyph: IconGlyph::Image,
    },
    SuiteIcon {
        slug: "browser",
        name: "Browser",
        category: "Internet",
        glyph: IconGlyph::Globe,
    },
    SuiteIcon {
        slug: "mail",
        name: "Mail",
        category: "Internet",
        glyph: IconGlyph::Mail,
    },
    SuiteIcon {
        slug: "calendar",
        name: "Calendar",
        category: "Productivity",
        glyph: IconGlyph::Calendar,
    },
    SuiteIcon {
        slug: "notes",
        name: "Notes",
        category: "Productivity",
        glyph: IconGlyph::Note,
    },
    SuiteIcon {
        slug: "media",
        name: "Media",
        category: "Media",
        glyph: IconGlyph::Play,
    },
    SuiteIcon {
        slug: "pdf",
        name: "PDF Reader",
        category: "Productivity",
        glyph: IconGlyph::Document,
    },
    SuiteIcon {
        slug: "office",
        name: "Office",
        category: "Productivity",
        glyph: IconGlyph::Office,
    },
    SuiteIcon {
        slug: "archive",
        name: "Archive",
        category: "Files",
        glyph: IconGlyph::Archive,
    },
    SuiteIcon {
        slug: "backup",
        name: "Backup",
        category: "Files",
        glyph: IconGlyph::Backup,
    },
    SuiteIcon {
        slug: "store",
        name: "Store",
        category: "System",
        glyph: IconGlyph::Store,
    },
    SuiteIcon {
        slug: "device-manager",
        name: "Device Manager",
        category: "System",
        glyph: IconGlyph::Chip,
    },
    SuiteIcon {
        slug: "disk-management",
        name: "Disk Management",
        category: "System",
        glyph: IconGlyph::Disk,
    },
    SuiteIcon {
        slug: "event-viewer",
        name: "Event Viewer",
        category: "System",
        glyph: IconGlyph::List,
    },
    SuiteIcon {
        slug: "services",
        name: "Services",
        category: "System",
        glyph: IconGlyph::Gear,
    },
    SuiteIcon {
        slug: "firewall",
        name: "Firewall",
        category: "Security",
        glyph: IconGlyph::Firewall,
    },
    SuiteIcon {
        slug: "security",
        name: "Security Center",
        category: "Security",
        glyph: IconGlyph::Shield,
    },
    SuiteIcon {
        slug: "recovery",
        name: "Recovery",
        category: "System",
        glyph: IconGlyph::Wrench,
    },
    SuiteIcon {
        slug: "calculator",
        name: "Calculator",
        category: "Utilities",
        glyph: IconGlyph::Calculator,
    },
    SuiteIcon {
        slug: "clock",
        name: "Clock",
        category: "Utilities",
        glyph: IconGlyph::Clock,
    },
    SuiteIcon {
        slug: "paint",
        name: "Paint",
        category: "Graphics",
        glyph: IconGlyph::Palette,
    },
    SuiteIcon {
        slug: "clipboard",
        name: "Clipboard",
        category: "Utilities",
        glyph: IconGlyph::Clipboard,
    },
    SuiteIcon {
        slug: "widgets",
        name: "Widgets",
        category: "Utilities",
        glyph: IconGlyph::Widgets,
    },
    SuiteIcon {
        slug: "settings",
        name: "Settings",
        category: "System",
        glyph: IconGlyph::Sliders,
    },
    SuiteIcon {
        slug: "shell",
        name: "Crabby Shell",
        category: "System",
        glyph: IconGlyph::Crab,
    },
    SuiteIcon {
        slug: "lock",
        name: "Lock Screen (Preview)",
        category: "Security",
        glyph: IconGlyph::Lock,
    },
    SuiteIcon {
        slug: "login",
        name: "Login Screen (Preview)",
        category: "Security",
        glyph: IconGlyph::Login,
    },
    SuiteIcon {
        slug: "window-management",
        name: "Window Management",
        category: "System",
        glyph: IconGlyph::Windows,
    },
    SuiteIcon {
        slug: "launcher",
        name: "Launcher",
        category: "System",
        glyph: IconGlyph::Grid,
    },
];

/// Draw one glyph centered at `c`, half-size `s`, in `color`.
pub fn draw_glyph(p: &mut Painter, glyph: IconGlyph, c: Point, s: f32, color: Color) {
    let (x, y) = (c.x, c.y);
    let w = (s * 0.16).max(1.6);
    match glyph {
        IconGlyph::Crab => crate::chrome::crab_mark(p, c, s * 0.92, color),
        IconGlyph::Folder => {
            p.rounded_rect(
                Rect::new(x - s, y - s * 0.55, s * 2.0, s * 1.35),
                s * 0.22,
                color,
            );
            p.rounded_rect(
                Rect::new(x - s, y - s * 0.85, s * 0.95, s * 0.45),
                s * 0.18,
                color,
            );
        }
        IconGlyph::Gauge => {
            p.circle_border(c, s * 0.9, w, color);
            p.line(c, Point::new(x + s * 0.55, y - s * 0.55), w, color);
            p.circle(c, s * 0.16, color);
        }
        IconGlyph::Terminal => {
            p.rounded_rect(
                Rect::new(x - s, y - s * 0.8, s * 2.0, s * 1.6),
                s * 0.2,
                color,
            );
            let ink = crate::chrome::hex(0x10243e);
            p.line(
                Point::new(x - s * 0.6, y - s * 0.35),
                Point::new(x - s * 0.15, y),
                w,
                ink,
            );
            p.line(
                Point::new(x - s * 0.15, y),
                Point::new(x - s * 0.6, y + s * 0.35),
                w,
                ink,
            );
            p.line(
                Point::new(x + s * 0.05, y + s * 0.42),
                Point::new(x + s * 0.62, y + s * 0.42),
                w,
                ink,
            );
        }
        IconGlyph::Pencil => {
            p.line(
                Point::new(x - s * 0.7, y + s * 0.7),
                Point::new(x + s * 0.55, y - s * 0.55),
                s * 0.42,
                color,
            );
            p.circle(Point::new(x + s * 0.72, y - s * 0.72), s * 0.24, color);
            p.line(
                Point::new(x - s * 0.85, y + s * 0.9),
                Point::new(x - s * 0.1, y + s * 0.9),
                w,
                color,
            );
        }
        IconGlyph::Image => {
            p.border(
                Rect::new(x - s, y - s * 0.8, s * 2.0, s * 1.6),
                s * 0.15,
                w,
                color,
            );
            p.circle(Point::new(x - s * 0.45, y - s * 0.3), s * 0.22, color);
            p.line(
                Point::new(x - s * 0.85, y + s * 0.65),
                Point::new(x - s * 0.1, y - s * 0.05),
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.1, y - s * 0.05),
                Point::new(x + s * 0.45, y + s * 0.45),
                w,
                color,
            );
            p.line(
                Point::new(x + s * 0.45, y + s * 0.45),
                Point::new(x + s * 0.85, y + s * 0.65),
                w,
                color,
            );
        }
        IconGlyph::Globe => {
            p.circle_border(c, s * 0.92, w, color);
            p.line(
                Point::new(x - s * 0.92, y),
                Point::new(x + s * 0.92, y),
                w * 0.8,
                color,
            );
            p.circle_border(c, s * 0.45, w * 0.8, color);
        }
        IconGlyph::Mail => {
            p.border(
                Rect::new(x - s, y - s * 0.7, s * 2.0, s * 1.4),
                s * 0.15,
                w,
                color,
            );
            p.line(
                Point::new(x - s, y - s * 0.7),
                Point::new(x, y + s * 0.15),
                w,
                color,
            );
            p.line(
                Point::new(x + s, y - s * 0.7),
                Point::new(x, y + s * 0.15),
                w,
                color,
            );
        }
        IconGlyph::Calendar => {
            p.border(
                Rect::new(x - s * 0.9, y - s * 0.75, s * 1.8, s * 1.65),
                s * 0.15,
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.9, y - s * 0.3),
                Point::new(x + s * 0.9, y - s * 0.3),
                w,
                color,
            );
            for dx in [-0.45, 0.0, 0.45] {
                p.circle(Point::new(x + dx * s, y + s * 0.28), s * 0.13, color);
            }
        }
        IconGlyph::Note => {
            p.border(
                Rect::new(x - s * 0.75, y - s * 0.95, s * 1.5, s * 1.9),
                s * 0.12,
                w,
                color,
            );
            for i in 0..3 {
                let ly = y - s * 0.45 + i as f32 * s * 0.45;
                p.line(
                    Point::new(x - s * 0.45, ly),
                    Point::new(x + s * 0.45, ly),
                    w * 0.85,
                    color,
                );
            }
        }
        IconGlyph::Play => {
            p.circle_border(c, s * 0.92, w, color);
            p.line(
                Point::new(x - s * 0.28, y - s * 0.45),
                Point::new(x - s * 0.28, y + s * 0.45),
                s * 0.3,
                color,
            );
            p.line(
                Point::new(x - s * 0.28, y - s * 0.45),
                Point::new(x + s * 0.55, y),
                s * 0.3,
                color,
            );
            p.line(
                Point::new(x - s * 0.28, y + s * 0.45),
                Point::new(x + s * 0.55, y),
                s * 0.3,
                color,
            );
        }
        IconGlyph::Document => {
            p.border(
                Rect::new(x - s * 0.7, y - s * 0.95, s * 1.4, s * 1.9),
                s * 0.12,
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.4, y - s * 0.4),
                Point::new(x + s * 0.4, y - s * 0.4),
                w * 0.85,
                color,
            );
            p.line(
                Point::new(x - s * 0.4, y),
                Point::new(x + s * 0.4, y),
                w * 0.85,
                color,
            );
            p.line(
                Point::new(x - s * 0.4, y + s * 0.4),
                Point::new(x + s * 0.15, y + s * 0.4),
                w * 0.85,
                color,
            );
        }
        IconGlyph::Office => {
            // Briefcase: handle, body, seam and clasp.
            p.border(
                Rect::new(x - s * 0.38, y - s * 0.92, s * 0.76, s * 0.42),
                s * 0.12,
                w,
                color,
            );
            p.border(
                Rect::new(x - s * 0.95, y - s * 0.5, s * 1.9, s * 1.35),
                s * 0.14,
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.95, y - s * 0.05),
                Point::new(x - s * 0.24, y - s * 0.05),
                w * 0.85,
                color,
            );
            p.line(
                Point::new(x + s * 0.24, y - s * 0.05),
                Point::new(x + s * 0.95, y - s * 0.05),
                w * 0.85,
                color,
            );
            p.border(
                Rect::new(x - s * 0.24, y - s * 0.24, s * 0.48, s * 0.38),
                s * 0.08,
                w * 0.85,
                color,
            );
        }
        IconGlyph::Archive => {
            p.border(
                Rect::new(x - s * 0.9, y - s * 0.85, s * 1.8, s * 1.7),
                s * 0.12,
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.9, y - s * 0.35),
                Point::new(x + s * 0.9, y - s * 0.35),
                w,
                color,
            );
            p.rounded_rect(
                Rect::new(x - s * 0.3, y + s * 0.05, s * 0.6, s * 0.28),
                s * 0.1,
                color,
            );
        }
        IconGlyph::Backup => {
            p.circle_border(c, s * 0.85, w, color);
            p.line(
                Point::new(x + s * 0.85, y - s * 0.25),
                Point::new(x + s * 0.45, y - s * 0.55),
                w,
                color,
            );
            p.line(
                Point::new(x + s * 0.85, y - s * 0.25),
                Point::new(x + s * 0.5, y + s * 0.12),
                w,
                color,
            );
            p.line(c, Point::new(x, y - s * 0.45), w, color);
            p.line(c, Point::new(x + s * 0.35, y + s * 0.1), w, color);
        }
        IconGlyph::Store => {
            p.line(
                Point::new(x - s, y - s * 0.35),
                Point::new(x - s * 0.7, y - s * 0.9),
                w,
                color,
            );
            p.line(
                Point::new(x + s, y - s * 0.35),
                Point::new(x + s * 0.7, y - s * 0.9),
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.7, y - s * 0.9),
                Point::new(x + s * 0.7, y - s * 0.9),
                w,
                color,
            );
            p.border(
                Rect::new(x - s * 0.8, y - s * 0.35, s * 1.6, s * 1.25),
                s * 0.1,
                w,
                color,
            );
            p.circle(Point::new(x - s * 0.45, y - s * 0.35), s * 0.2, color);
            p.circle(Point::new(x + s * 0.45, y - s * 0.35), s * 0.2, color);
        }
        IconGlyph::Chip => {
            p.border(
                Rect::new(x - s * 0.6, y - s * 0.6, s * 1.2, s * 1.2),
                s * 0.12,
                w,
                color,
            );
            p.rounded_rect(
                Rect::new(x - s * 0.28, y - s * 0.28, s * 0.56, s * 0.56),
                s * 0.08,
                color,
            );
            for i in -1..=1 {
                let d = i as f32 * s * 0.45;
                p.line(
                    Point::new(x + d, y - s * 0.6),
                    Point::new(x + d, y - s * 0.95),
                    w * 0.85,
                    color,
                );
                p.line(
                    Point::new(x + d, y + s * 0.6),
                    Point::new(x + d, y + s * 0.95),
                    w * 0.85,
                    color,
                );
                p.line(
                    Point::new(x - s * 0.6, y + d),
                    Point::new(x - s * 0.95, y + d),
                    w * 0.85,
                    color,
                );
                p.line(
                    Point::new(x + s * 0.6, y + d),
                    Point::new(x + s * 0.95, y + d),
                    w * 0.85,
                    color,
                );
            }
        }
        IconGlyph::Disk => {
            p.circle_border(c, s * 0.92, w, color);
            p.circle_border(c, s * 0.34, w * 0.85, color);
            p.circle(c, s * 0.12, color);
        }
        IconGlyph::List => {
            for i in 0..3 {
                let ly = y - s * 0.55 + i as f32 * s * 0.55;
                p.circle(Point::new(x - s * 0.75, ly), s * 0.14, color);
                p.line(
                    Point::new(x - s * 0.4, ly),
                    Point::new(x + s * 0.85, ly),
                    w,
                    color,
                );
            }
        }
        IconGlyph::Gear => {
            p.circle_border(c, s * 0.55, w, color);
            p.circle(c, s * 0.18, color);
            for i in 0..8 {
                let a = i as f32 / 8.0 * std::f32::consts::TAU;
                p.line(
                    Point::new(x + a.cos() * s * 0.68, y + a.sin() * s * 0.68),
                    Point::new(x + a.cos() * s * 0.98, y + a.sin() * s * 0.98),
                    w,
                    color,
                );
            }
        }
        IconGlyph::Shield => {
            p.line(
                Point::new(x - s * 0.75, y - s * 0.85),
                Point::new(x + s * 0.75, y - s * 0.85),
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.75, y - s * 0.85),
                Point::new(x - s * 0.75, y + s * 0.1),
                w,
                color,
            );
            p.line(
                Point::new(x + s * 0.75, y - s * 0.85),
                Point::new(x + s * 0.75, y + s * 0.1),
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.75, y + s * 0.1),
                Point::new(x, y + s * 0.95),
                w,
                color,
            );
            p.line(
                Point::new(x + s * 0.75, y + s * 0.1),
                Point::new(x, y + s * 0.95),
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.32, y - s * 0.05),
                Point::new(x - s * 0.05, y + s * 0.28),
                w,
                color,
            );
            p.line(
                Point::new(x - s * 0.05, y + s * 0.28),
                Point::new(x + s * 0.42, y - s * 0.38),
                w,
                color,
            );
        }
        IconGlyph::Wrench => {
            p.line(
                Point::new(x - s * 0.65, y + s * 0.75),
                Point::new(x + s * 0.35, y - s * 0.25),
                s * 0.34,
                color,
            );
            p.circle_border(Point::new(x + s * 0.55, y - s * 0.5), s * 0.42, w, color);
        }
        IconGlyph::Calculator => {
            p.border(
                Rect::new(x - s * 0.65, y - s * 0.95, s * 1.3, s * 1.9),
                s * 0.12,
                w,
                color,
            );
            p.rounded_rect(
                Rect::new(x - s * 0.42, y - s * 0.72, s * 0.84, s * 0.4),
                s * 0.06,
                color,
            );
            for row in 0..3 {
                for col in 0..3 {
                    p.circle(
                        Point::new(
                            x - s * 0.38 + col as f32 * s * 0.38,
                            y + s * 0.05 + row as f32 * s * 0.38,
                        ),
                        s * 0.11,
                        color,
                    );
                }
            }
        }
        IconGlyph::Clock => {
            p.circle_border(c, s * 0.92, w, color);
            p.line(c, Point::new(x, y - s * 0.55), w, color);
            p.line(c, Point::new(x + s * 0.42, y + s * 0.18), w, color);
        }
        IconGlyph::Palette => {
            p.circle_border(c, s * 0.92, w, color);
            for (dx, dy) in [(-0.4, -0.35), (0.15, -0.5), (0.5, -0.05), (-0.15, 0.35)] {
                p.circle(Point::new(x + dx * s, y + dy * s), s * 0.16, color);
            }
        }
        IconGlyph::Clipboard => {
            p.border(
                Rect::new(x - s * 0.7, y - s * 0.8, s * 1.4, s * 1.75),
                s * 0.12,
                w,
                color,
            );
            p.rounded_rect(
                Rect::new(x - s * 0.32, y - s * 1.0, s * 0.64, s * 0.4),
                s * 0.1,
                color,
            );
            for i in 0..3 {
                let ly = y - s * 0.25 + i as f32 * s * 0.42;
                p.line(
                    Point::new(x - s * 0.42, ly),
                    Point::new(x + s * 0.42, ly),
                    w * 0.85,
                    color,
                );
            }
        }
        IconGlyph::Widgets => {
            // Widget board: one tall tile, two stacked tiles.
            p.border(
                Rect::new(x - s * 0.9, y - s * 0.85, s * 0.85, s * 1.7),
                s * 0.16,
                w,
                color,
            );
            p.border(
                Rect::new(x + s * 0.12, y - s * 0.85, s * 0.78, s * 0.78),
                s * 0.16,
                w,
                color,
            );
            p.rounded_rect(
                Rect::new(x + s * 0.12, y + s * 0.12, s * 0.78, s * 0.73),
                s * 0.16,
                color,
            );
            p.circle(Point::new(x - s * 0.48, y - s * 0.35), s * 0.17, color);
        }
        IconGlyph::Sliders => {
            for (i, frac) in [0.3f32, 0.7, 0.45].iter().enumerate() {
                let ly = y - s * 0.55 + i as f32 * s * 0.55;
                p.line(
                    Point::new(x - s * 0.85, ly),
                    Point::new(x + s * 0.85, ly),
                    w,
                    color,
                );
                p.circle(
                    Point::new(x - s * 0.85 + frac * s * 1.7, ly),
                    s * 0.2,
                    color,
                );
            }
        }
        IconGlyph::Search => {
            p.circle_border(Point::new(x - s * 0.18, y - s * 0.18), s * 0.62, w, color);
            p.line(
                Point::new(x + s * 0.28, y + s * 0.28),
                Point::new(x + s * 0.85, y + s * 0.85),
                w * 1.3,
                color,
            );
        }
        IconGlyph::Pin => {
            // Push-pin: head bar, tapered body, needle.
            p.line(
                Point::new(x - s * 0.62, y - s * 0.78),
                Point::new(x + s * 0.62, y - s * 0.78),
                w * 1.5,
                color,
            );
            p.line(
                Point::new(x - s * 0.38, y - s * 0.78),
                Point::new(x - s * 0.14, y + s * 0.28),
                w * 1.4,
                color,
            );
            p.line(
                Point::new(x + s * 0.38, y - s * 0.78),
                Point::new(x + s * 0.14, y + s * 0.28),
                w * 1.4,
                color,
            );
            p.line(
                Point::new(x, y + s * 0.28),
                Point::new(x, y + s * 0.92),
                w,
                color,
            );
        }
        IconGlyph::Grid => {
            for dx in [-0.52, 0.52] {
                for dy in [-0.52, 0.52] {
                    p.rounded_rect(
                        Rect::new(
                            x + dx * s - s * 0.34,
                            y + dy * s - s * 0.34,
                            s * 0.68,
                            s * 0.68,
                        ),
                        s * 0.16,
                        color,
                    );
                }
            }
        }
        IconGlyph::Firewall => {
            // Brick wall: courses with offset vertical joints.
            p.border(
                Rect::new(x - s, y - s * 0.78, s * 2.0, s * 1.56),
                s * 0.1,
                w,
                color,
            );
            for i in 1..3 {
                let ly = y - s * 0.78 + i as f32 * s * 0.52;
                p.line(
                    Point::new(x - s, ly),
                    Point::new(x + s, ly),
                    w * 0.85,
                    color,
                );
            }
            for (row, off) in [(0.0f32, -0.34f32), (1.0, 0.34), (2.0, -0.34)] {
                let top = y - s * 0.78 + row * s * 0.52;
                p.line(
                    Point::new(x + off * s, top),
                    Point::new(x + off * s, top + s * 0.52),
                    w * 0.85,
                    color,
                );
                p.line(
                    Point::new(x - off * s, top),
                    Point::new(x - off * s, top + s * 0.52),
                    w * 0.85,
                    color,
                );
            }
        }
        IconGlyph::Bell => {
            p.circle_border(Point::new(x, y - s * 0.18), s * 0.62, w, color);
            p.line(
                Point::new(x - s * 0.8, y + s * 0.52),
                Point::new(x + s * 0.8, y + s * 0.52),
                w,
                color,
            );
            p.circle(Point::new(x, y + s * 0.82), s * 0.16, color);
        }
        IconGlyph::Lock => {
            p.border(
                Rect::new(x - s * 0.78, y - s * 0.08, s * 1.56, s * 0.95),
                s * 0.14,
                w,
                color,
            );
            p.circle_border(Point::new(x, y - s * 0.08), s * 0.48, w, color);
            p.circle(Point::new(x, y + s * 0.38), s * 0.15, color);
        }
        IconGlyph::Windows => {
            // Tiled panes: master left, stack right.
            p.border(
                Rect::new(x - s * 0.95, y - s * 0.8, s * 1.05, s * 1.6),
                3.0,
                w,
                color,
            );
            p.border(
                Rect::new(x + s * 0.25, y - s * 0.8, s * 0.7, s * 0.72),
                3.0,
                w,
                color,
            );
            p.border(
                Rect::new(x + s * 0.25, y + s * 0.08, s * 0.7, s * 0.72),
                3.0,
                w,
                color,
            );
        }
        IconGlyph::Login => {
            // Person + entry arrow.
            p.circle_border(Point::new(x - s * 0.22, y - s * 0.42), s * 0.34, w, color);
            let mut prev = Point::new(x - s * 0.85, y + s * 0.8);
            for i in 1..=16 {
                let a = std::f32::consts::PI + std::f32::consts::PI * i as f32 / 16.0;
                let pt = Point::new(
                    x - s * 0.22 + s * 0.63 * a.cos(),
                    y + s * 0.8 + s * 0.62 * a.sin(),
                );
                p.line(prev, pt, w, color);
                prev = pt;
            }
            p.line(
                Point::new(x + s * 0.3, y + s * 0.05),
                Point::new(x + s * 0.9, y + s * 0.05),
                w,
                color,
            );
            p.line(
                Point::new(x + s * 0.62, y - s * 0.22),
                Point::new(x + s * 0.9, y + s * 0.05),
                w,
                color,
            );
            p.line(
                Point::new(x + s * 0.62, y + s * 0.32),
                Point::new(x + s * 0.9, y + s * 0.05),
                w,
                color,
            );
        }
        IconGlyph::Generic => {
            p.border(
                Rect::new(x - s * 0.85, y - s * 0.85, s * 1.7, s * 1.7),
                s * 0.25,
                w,
                color,
            );
            p.circle(c, s * 0.22, color);
        }
    }
}

/// Look up a suite icon by the app ids other suite apps use:
/// `suite:<slug>`, `crabby-<slug>`, bare `<slug>`, and the
/// explorer's binary name `crabbyfiles`.
pub fn suite_icon_for_app_id(app_id: &str) -> Option<&'static SuiteIcon> {
    // Exact forms only (proof175): the crabbyfiles alias does
    // not chain through a prefix (crabby-crabbyfiles /
    // suite:crabby-mail are identities no writer emits).
    if app_id == "crabbyfiles" {
        return SUITE_ICONS.iter().find(|i| i.slug == "files");
    }
    let slug = app_id
        .strip_prefix("suite:")
        .or_else(|| app_id.strip_prefix("crabby-"))
        .unwrap_or(app_id);
    SUITE_ICONS.iter().find(|i| i.slug == slug)
}

/// App tile icon: tinted rounded square with a white glyph, or
/// the app's initial letter when `initial` is given (discovered
/// apps without a glyph). Same geometry the launcher always
/// drew, now shared so shell/launcher/store tiles match.
pub fn draw_app_tile_icon(
    text: &Text,
    p: &mut Painter,
    glyph: IconGlyph,
    initial: Option<char>,
    tint: u32,
    center: Point,
    size: f32,
) {
    let r = Rect::new(center.x - size / 2.0, center.y - size / 2.0, size, size);
    // Layered app-icon tile: soft shadow, gradient tint (lit from
    // above), hairline rim and top sheen — same material language
    // as chrome cards/buttons.
    let base = chrome::hex(tint);
    p.shadow(
        r,
        size * 0.24,
        Point::new(0.0, size * 0.045),
        size * 0.14,
        Color::BLACK.with_alpha(56),
    );
    p.rounded_rect_gradient(
        r,
        size * 0.24,
        base.lerp(Color::WHITE, 0.22),
        base.lerp(Color::BLACK, 0.10),
    );
    p.border(r, size * 0.24, 1.0, Color::WHITE.with_alpha(64));
    p.fill_rect(
        Rect::new(
            r.x() + size * 0.24,
            r.y() + 1.0,
            (size - size * 0.48).max(0.0),
            1.0,
        ),
        Color::WHITE.with_alpha(110),
    );
    match initial {
        Some(c) => {
            let s = c.to_uppercase().to_string();
            text.draw_center(
                p,
                &s,
                center.x,
                center.y + size * 0.19,
                size * 0.52,
                Color::WHITE,
                true,
            );
        }
        None => draw_glyph(p, glyph, center, size * 0.32, Color::WHITE),
    }
}

/// Standalone SVG (64x64) of one glyph on its tinted tile, for
/// installers / `.desktop` Icon= / web use. White line glyph,
/// same shapes as [`draw_glyph`] simplified to SVG primitives.
pub fn svg_icon(glyph: IconGlyph, tint: u32, title: &str) -> String {
    // The title lands in an attribute (aria-label) and element
    // text: escape quotes as well as angle brackets, and drop
    // control/bidi-format characters that corrupt or spoof the
    // accessible name.
    let mut escaped = String::with_capacity(title.len().min(1024));
    for c in title.chars().take(256) {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            c if crate::chrome::is_spoof_char(c) => {}
            c => escaped.push(c),
        }
    }
    // A spoof/whitespace-only title must not ship a blank
    // accessible name (proof175).
    let title = if escaped.trim().is_empty() {
        "Crabby icon".to_string()
    } else {
        escaped
    };
    let tint = tint & 0x00ff_ffff;
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\" role=\"img\" aria-label=\"{title}\">\n\
         <title>{title}</title>\n\
         <rect x=\"2\" y=\"2\" width=\"60\" height=\"60\" rx=\"14\" fill=\"#{tint:06x}\"/>\n\
         <g fill=\"none\" stroke=\"#ffffff\" stroke-width=\"3.4\" stroke-linecap=\"round\" stroke-linejoin=\"round\">\n{}</g>\n</svg>\n",
        svg_glyph(glyph)
    )
}

fn svg_glyph(g: IconGlyph) -> &'static str {
    use IconGlyph as G;
    match g {
        G::Crab => "<ellipse cx=\"32\" cy=\"37\" rx=\"13\" ry=\"9\" fill=\"#f06423\" stroke=\"none\"/><circle cx=\"14\" cy=\"25\" r=\"6\" fill=\"#f06423\" stroke=\"none\"/><circle cx=\"50\" cy=\"25\" r=\"6\" fill=\"#f06423\" stroke=\"none\"/><circle cx=\"27\" cy=\"27\" r=\"2.6\" fill=\"#ffffff\" stroke=\"none\"/><circle cx=\"37\" cy=\"27\" r=\"2.6\" fill=\"#ffffff\" stroke=\"none\"/><path d=\"M20 44l-7 6M26 46l-4 7M44 44l7 6M38 46l4 7\"/>",
        G::Folder => "<path d=\"M12 24a4 4 0 0 1 4-4h10l5 6h17a4 4 0 0 1 4 4v16a4 4 0 0 1-4 4H16a4 4 0 0 1-4-4z\" fill=\"#ffffff\" stroke=\"none\"/>",
        G::Gauge => "<circle cx=\"32\" cy=\"34\" r=\"18\"/><path d=\"M32 34l10-10\"/><circle cx=\"32\" cy=\"34\" r=\"3\" fill=\"#ffffff\"/>",
        G::Terminal => "<rect x=\"12\" y=\"16\" width=\"40\" height=\"32\" rx=\"5\"/><path d=\"M20 26l8 6-8 6M32 40h12\"/>",
        G::Pencil => "<path d=\"M16 48l3-11L42 14l8 8-23 23z\"/><path d=\"M38 18l8 8M14 54h36\"/>",
        G::Image => "<rect x=\"12\" y=\"16\" width=\"40\" height=\"32\" rx=\"4\"/><circle cx=\"23\" cy=\"26\" r=\"3.5\"/><path d=\"M14 44l12-11 8 7 6-5 10 9\"/>",
        G::Globe => "<circle cx=\"32\" cy=\"32\" r=\"19\"/><path d=\"M13 32h38M32 13c7 6 7 32 0 38M32 13c-7 6-7 32 0 38\"/>",
        G::Mail => "<rect x=\"11\" y=\"18\" width=\"42\" height=\"28\" rx=\"4\"/><path d=\"M12 20l20 15 20-15\"/>",
        G::Calendar => "<rect x=\"13\" y=\"15\" width=\"38\" height=\"36\" rx=\"4\"/><path d=\"M13 26h38M22 11v8M42 11v8\"/><circle cx=\"23\" cy=\"36\" r=\"2.4\" fill=\"#ffffff\"/><circle cx=\"32\" cy=\"36\" r=\"2.4\" fill=\"#ffffff\"/><circle cx=\"41\" cy=\"36\" r=\"2.4\" fill=\"#ffffff\"/>",
        G::Note => "<rect x=\"18\" y=\"11\" width=\"28\" height=\"42\" rx=\"3\"/><path d=\"M25 23h14M25 32h14M25 41h9\"/>",
        G::Play => "<circle cx=\"32\" cy=\"32\" r=\"19\"/><path d=\"M27 23l14 9-14 9z\" fill=\"#ffffff\"/>",
        G::Document => "<path d=\"M20 10h16l9 9v35H20z\"/><path d=\"M36 10v9h9M26 30h13M26 39h13\"/>",
        G::Office => "<rect x=\"22\" y=\"10\" width=\"20\" height=\"10\" rx=\"3\"/><rect x=\"10\" y=\"20\" width=\"44\" height=\"30\" rx=\"4\"/><path d=\"M10 32h16M38 32h16\"/><rect x=\"26\" y=\"28\" width=\"12\" height=\"9\" rx=\"2\"/>",
        G::Archive => "<rect x=\"12\" y=\"15\" width=\"40\" height=\"11\" rx=\"2\"/><path d=\"M16 26v24h32V26M27 35h10\"/>",
        G::Backup => "<path d=\"M20 44a10 10 0 1 1 3-19 13 13 0 0 1 24 4 9 9 0 0 1-3 15z\"/><path d=\"M32 30v14M26 38l6 6 6-6\"/>",
        G::Store => "<path d=\"M14 24l4-11h28l4 11a7 7 0 0 1-14 0 7 7 0 0 1-14 0 7 7 0 0 1-8-2z\"/><path d=\"M17 34v17h30V34M26 51V40h12v11\"/>",
        G::Chip => "<rect x=\"20\" y=\"20\" width=\"24\" height=\"24\" rx=\"3\"/><rect x=\"28\" y=\"28\" width=\"8\" height=\"8\"/><path d=\"M26 20v-7M38 20v-7M26 51v-7M38 51v-7M20 26h-7M20 38h-7M51 26h-7M51 38h-7\"/>",
        G::Disk => "<ellipse cx=\"32\" cy=\"18\" rx=\"17\" ry=\"6\"/><path d=\"M15 18v28c0 3 8 6 17 6s17-3 17-6V18M15 32c0 3 8 6 17 6s17-3 17-6\"/>",
        G::List => "<path d=\"M24 19h28M24 32h28M24 45h28\"/><circle cx=\"15\" cy=\"19\" r=\"2.6\" fill=\"#ffffff\"/><circle cx=\"15\" cy=\"32\" r=\"2.6\" fill=\"#ffffff\"/><circle cx=\"15\" cy=\"45\" r=\"2.6\" fill=\"#ffffff\"/>",
        G::Gear => "<circle cx=\"32\" cy=\"32\" r=\"7\"/><path d=\"M32 12v8M32 44v8M12 32h8M44 32h8M18 18l6 6M40 40l6 6M46 18l-6 6M24 40l-6 6\"/>",
        G::Shield => "<path d=\"M32 11l17 6v14c0 11-7 18-17 22C22 49 15 42 15 31V17z\"/><path d=\"M24 32l6 6 11-12\"/>",
        G::Wrench => "<path d=\"M41 13a11 11 0 0 0-13 14L14 41a6 6 0 0 0 9 9l14-14a11 11 0 0 0 14-13l-8 8-8-2-2-8z\"/>",
        G::Calculator => "<rect x=\"18\" y=\"10\" width=\"28\" height=\"44\" rx=\"4\"/><path d=\"M24 20h16\"/><circle cx=\"25\" cy=\"31\" r=\"2\" fill=\"#ffffff\"/><circle cx=\"32\" cy=\"31\" r=\"2\" fill=\"#ffffff\"/><circle cx=\"39\" cy=\"31\" r=\"2\" fill=\"#ffffff\"/><circle cx=\"25\" cy=\"40\" r=\"2\" fill=\"#ffffff\"/><circle cx=\"32\" cy=\"40\" r=\"2\" fill=\"#ffffff\"/><circle cx=\"39\" cy=\"40\" r=\"2\" fill=\"#ffffff\"/>",
        G::Clock => "<circle cx=\"32\" cy=\"32\" r=\"19\"/><path d=\"M32 21v11l8 5\"/>",
        G::Palette => "<circle cx=\"32\" cy=\"32\" r=\"19\"/><circle cx=\"24\" cy=\"25\" r=\"3\" fill=\"#ffffff\"/><circle cx=\"38\" cy=\"23\" r=\"3\" fill=\"#ffffff\"/><circle cx=\"22\" cy=\"38\" r=\"3\" fill=\"#ffffff\"/><circle cx=\"40\" cy=\"40\" r=\"4\"/>",
        G::Clipboard => "<rect x=\"17\" y=\"14\" width=\"30\" height=\"40\" rx=\"4\"/><rect x=\"25\" y=\"9\" width=\"14\" height=\"9\" rx=\"3\"/><path d=\"M24 30h16M24 39h11\"/>",
        G::Widgets => "<rect x=\"13\" y=\"13\" width=\"17\" height=\"38\" rx=\"4\"/><rect x=\"35\" y=\"13\" width=\"16\" height=\"17\" rx=\"4\"/><rect x=\"35\" y=\"35\" width=\"16\" height=\"16\" rx=\"4\" fill=\"#ffffff\"/>",
        G::Sliders => "<path d=\"M14 22h36M14 42h36\"/><circle cx=\"25\" cy=\"22\" r=\"5\" fill=\"#ffffff\"/><circle cx=\"40\" cy=\"42\" r=\"5\" fill=\"#ffffff\"/>",
        G::Search => "<circle cx=\"28\" cy=\"28\" r=\"15\"/><path d=\"M39 39l13 13\"/>",
        G::Pin => "<path d=\"M18 16h28M24 16l4 20h8l4-20M32 36v16\"/>",
        G::Grid => "<rect x=\"13\" y=\"13\" width=\"16\" height=\"16\" rx=\"4\" fill=\"#ffffff\" stroke=\"none\"/><rect x=\"35\" y=\"13\" width=\"16\" height=\"16\" rx=\"4\" fill=\"#ffffff\" stroke=\"none\"/><rect x=\"13\" y=\"35\" width=\"16\" height=\"16\" rx=\"4\" fill=\"#ffffff\" stroke=\"none\"/><rect x=\"35\" y=\"35\" width=\"16\" height=\"16\" rx=\"4\" fill=\"#ffffff\" stroke=\"none\"/>",
        G::Firewall => "<rect x=\"11\" y=\"15\" width=\"42\" height=\"34\" rx=\"3\"/><path d=\"M11 26h42M11 38h42M24 15v11M40 15v11M32 26v12M24 38v11M40 38v11\"/>",
        G::Bell => "<path d=\"M32 13a15 15 0 0 1 15 15c0 10 3 13 5 15H12c2-2 5-5 5-15a15 15 0 0 1 15-15z\"/><circle cx=\"32\" cy=\"51\" r=\"3.4\" fill=\"#ffffff\"/>",
        G::Lock => "<rect x=\"15\" y=\"29\" width=\"34\" height=\"23\" rx=\"4\"/><path d=\"M22 29v-7a10 10 0 0 1 20 0v7\"/><circle cx=\"32\" cy=\"40\" r=\"3\" fill=\"#ffffff\"/>",
        G::Windows => "<rect x=\"13\" y=\"15\" width=\"21\" height=\"34\" rx=\"3\"/><rect x=\"38\" y=\"15\" width=\"14\" height=\"15\" rx=\"3\"/><rect x=\"38\" y=\"34\" width=\"14\" height=\"15\" rx=\"3\"/>",
        G::Login => "<circle cx=\"26\" cy=\"22\" r=\"8\"/><path d=\"M12 52a14 14 0 0 1 28 0M40 36h14M47 29l7 7-7 7\"/>",
        G::Generic => "<rect x=\"14\" y=\"14\" width=\"36\" height=\"36\" rx=\"8\"/><circle cx=\"32\" cy=\"32\" r=\"5\" fill=\"#ffffff\"/>",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use render::Framebuffer;
    use std::collections::HashSet;

    #[test]
    fn glyph_name_roundtrip() {
        for g in IconGlyph::ALL {
            assert_eq!(IconGlyph::from_name(g.name()), g);
        }
        assert_eq!(IconGlyph::from_name("nope"), IconGlyph::Generic);
        // proof124: padded/case-folded spellings are not slugs.
        assert_eq!(IconGlyph::from_name(" Pin "), IconGlyph::Generic);
    }

    #[test]
    fn suite_icons_are_distinct_per_app() {
        let mut slugs = HashSet::new();
        let mut tiles = HashSet::new();
        for icon in SUITE_ICONS {
            assert!(slugs.insert(icon.slug), "duplicate slug {}", icon.slug);
            assert!(
                tiles.insert((icon.glyph, icon.tint())),
                "{} shares an identical tile with another suite app",
                icon.slug
            );
            assert_ne!(icon.glyph, IconGlyph::Generic, "{}", icon.slug);
        }
        assert_eq!(SUITE_ICONS.len(), 33);
    }

    #[test]
    fn every_glyph_draws_pixels() {
        let text = Text::load();
        for g in IconGlyph::ALL {
            let mut fb = Framebuffer::new(64, 64);
            {
                let mut p = Painter::new(&mut fb);
                draw_app_tile_icon(
                    &text,
                    &mut p,
                    g,
                    None,
                    0x10243e,
                    Point::new(32.0, 32.0),
                    56.0,
                );
            }
            let white = fb
                .pixels()
                .iter()
                .filter(|px| **px & 0x00ff_ffff == 0x00ff_ffff)
                .count();
            // Crab glyph is orange, not white; it still paints.
            let painted = fb.pixels().iter().filter(|px| **px != 0).count();
            assert!(painted > 500, "{g:?} painted {painted}");
            if g != IconGlyph::Crab {
                assert!(white > 20, "{g:?} white pixels {white}");
            }
        }
    }

    #[test]
    fn app_id_lookup_forms() {
        for (id, slug) in [
            ("suite:mail", "mail"),
            ("crabby-mail", "mail"),
            ("mail", "mail"),
            ("crabbyfiles", "files"),
            ("suite:files", "files"),
        ] {
            assert_eq!(suite_icon_for_app_id(id).unwrap().slug, slug, "{id}");
        }
        assert!(suite_icon_for_app_id("firefox").is_none());
        assert!(suite_icon_for_app_id("").is_none());
    }

    #[test]
    fn svg_icons_are_standalone_and_escaped() {
        for icon in SUITE_ICONS {
            let svg = svg_icon(icon.glyph, icon.tint(), icon.name);
            assert!(svg.starts_with("<svg "), "{}", icon.slug);
            assert!(svg.contains(&format!("#{:06x}", icon.tint())));
            assert!(svg.contains(icon.name));
            assert!(svg.trim_end().ends_with("</svg>"));
            assert!(svg.is_ascii(), "{} svg not ascii", icon.slug);
        }
        assert!(svg_icon(IconGlyph::Pin, 0, "a<b&c").contains("a&lt;b&amp;c"));
    }

    #[test]
    fn proof61_svg_title_cannot_break_out_of_attribute() {
        // The title lands inside aria-label="...": an unescaped
        // quote is attribute breakout (inline-SVG script
        // injection on the website), and bidi/control characters
        // spoof or corrupt the accessible name. A tint wider
        // than 24 bits must not emit an invalid 8-digit colour.
        let svg = svg_icon(
            IconGlyph::Pin,
            0xff12_3456,
            "x\" onload=\"alert(1)\u{202e}\u{0}<&",
        );
        assert!(!svg.contains("onload=\""), "{svg}");
        assert!(svg.contains("&quot;"), "{svg}");
        assert!(!svg.contains('\u{202e}') && !svg.contains('\u{0}'), "{svg}");
        assert!(svg.contains("fill=\"#123456\""), "{svg}");
    }

    #[test]
    fn proof74_svg_title_strips_isolates_and_is_bounded() {
        // proof61 stripped embeddings/overrides; bidi isolates,
        // line/paragraph separators, soft hyphen and deprecated
        // format chars still spoofed the accessible name, and a
        // hostile title grew the SVG without bound.
        let svg = svg_icon(
            IconGlyph::Pin,
            0x123456,
            "Pay\u{2066}now\u{2028}later\u{00ad}\u{180e}\u{206a}",
        );
        for c in ['\u{2066}', '\u{2028}', '\u{00ad}', '\u{180e}', '\u{206a}'] {
            assert!(!svg.contains(c), "svg kept {c:?}: {svg}");
        }
        let svg = svg_icon(IconGlyph::Pin, 0x123456, &"x".repeat(100_000));
        assert!(svg.len() < 2_000, "svg grew to {} bytes", svg.len());
    }
}

#[cfg(test)]
mod proof124_tests {
    use super::*;
    #[test]
    fn proof124_from_name_exact_slug_only() {
        assert_eq!(IconGlyph::from_name("folder"), IconGlyph::Folder);
        for bad in [" Folder ", "FOLDER", "folder\n", "fol\u{202e}der", ""] {
            assert_eq!(IconGlyph::from_name(bad), IconGlyph::Generic, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof175_tests {
    use super::*;
    #[test]
    fn proof175_app_id_alias_not_chained_and_svg_title_never_blank() {
        // Exact forms only: chaining crabby- + crabbyfiles alias
        // minted a suite identity no writer emits.
        assert!(suite_icon_for_app_id("crabby-crabbyfiles").is_none());
        assert!(suite_icon_for_app_id("suite:crabby-mail").is_none());
        assert_eq!(suite_icon_for_app_id("crabbyfiles").unwrap().slug, "files");
        assert_eq!(suite_icon_for_app_id("crabby-mail").unwrap().slug, "mail");
        // A spoof/whitespace-only title must not ship a blank
        // accessible name.
        for title in ["", "   ", "\u{202e}\u{200b}", "\u{a0}"] {
            let svg = svg_icon(IconGlyph::Mail, 0x123456, title);
            assert!(
                svg.contains("aria-label=\"Crabby icon\""),
                "{title:?}: {svg}"
            );
            assert!(svg.contains("<title>Crabby icon</title>"), "{title:?}");
        }
        assert!(svg_icon(IconGlyph::Mail, 0, "Mail").contains("aria-label=\"Mail\""));
    }
}
