//! Dependency-free text engine foundations for CrabbyFiles.
//!
//! Implemented from the TrueType/OpenType specifications using only `std`:
//! - TrueType font parsing: offset table (including `.ttc` collection
//!   faces, sharing one copy of the file bytes), `cmap` formats 4 and
//!   12, `head`,
//!   `hhea`, `maxp`, `hmtx`, `loca`, and `glyf` (simple + composite outlines);
//!   CFF-flavored OpenType (`.otf`, CID-keyed CJK `.ttc` faces) via
//!   Type 2 charstrings (see `cff`).
//! - Glyph rasterization to an alpha-coverage bitmap by flattening quadratic
//!   Bézier outlines and scanline-filling with supersampling.
//! - Text measurement (advance-width based).
//! - OpenType shaping basics: GSUB ligatures, kern + GPOS pair kerning.
//! - Complex scripts: Arabic positional forms (isol/init/medi/fina),
//!   Indic reordering basics (pre-base matra, reph), emoji ZWJ clusters.
//! - Font fallback: directory scanning, cmap-coverage resolution,
//!   per-font shaping runs for mixed-script text.
//! - Variable fonts: fvar/avar axes + instances, HVAR advances,
//!   gvar outlines with IUP.
//! - Bidirectional algorithm subset (UAX #9) and greedy line breaking.
//! - Grapheme-cluster and word-boundary segmentation (basic UAX #29 subset:
//!   combining marks, ZWJ sequences, regional-indicator pairs, CRLF, emoji
//!   modifiers, variation selectors, Hangul Jamo sequences).

pub mod bidi;
mod cff;
pub mod complex;
pub mod fallback;
mod font;
pub mod linebreak;
mod raster;
mod segment;
pub mod shaping;
pub mod variable;

pub use font::{Contour, Font, FontError, GlyphId, Outline, Point};
pub use raster::{
    rasterize_outline, AlphaBitmap, MAX_BITMAP_DIM, MAX_BITMAP_PIXELS, MAX_FLATTENED_POINTS,
};
pub use segment::{
    grapheme_boundaries, grapheme_count, graphemes, is_combining_mark, is_extended_pictographic,
    reverse_graphemes, snap_to_grapheme_boundary, tail_graphemes, truncate_graphemes,
    word_boundaries, words,
};

pub use bidi::{
    base_direction, bidi_class, bidi_levels, contains_rtl, level_runs, reorder_visual,
    visual_order, BaseDirection, BidiClass,
};
pub use complex::{arabic_forms, indic_reorder, ArabicForm, JoiningType};
pub use fallback::{
    discover_font_in_dirs, embedded_fallback_font, fontconfig_dirs_from_conf, load_mono_font,
    load_ui_font, load_ui_font_semibold, system_font_dirs, xdg_font_dirs, FallbackRun,
    FontDatabase, FontFace, FontKind, MAX_FACES, MAX_FONT_FILE_BYTES, MAX_SCAN_DEPTH,
    MAX_SCAN_FILES,
};
pub use linebreak::{break_lines, break_lines_with, hyphenation_points, WrapOptions};
pub use shaping::{ShapedGlyph, Shaper};
pub use variable::{NamedInstance, VariableInfo, VariationAxis};
