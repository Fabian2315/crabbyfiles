//! Crabby's minimal pure-Rust web engine slice (P2).
//!
//! Real today, deliberately small and labeled as such in the UI:
//!
//! * Fetch: `file://`, `data:text/html|text/plain`, `http://`
//!   (own HTTP/1.1 client, redirects, chunked bodies) and
//!   `https://` over the existing foundation TLS 1.3 client
//!   (system roots, hostname verification, no downgrade).
//! * HTML: tokenizer + DOM tree with entity decoding, void and
//!   raw-text elements, implied end tags (`p`/`li`/`tr`/`td`...),
//!   and mismatched-tag recovery. Not the full HTML5 tree
//!   construction algorithm.
//! * CSS: `<style>` + inline `style=` + external sheets and
//!   `@import` (with `layer`/`supports`/media conditions);
//!   selectors with descendant/child/adjacent/general sibling
//!   and column combinators, namespace prefixes, attribute
//!   operators (`= ~= |= ^= $= *=`, `i`/`s` flags, HTML's
//!   case-insensitive value list), full ident/string escape
//!   decoding, structural pseudo-classes (`:first/last/nth-*`
//!   including the `of <selector-list>` filter, of-type
//!   variants, `:root`, `:scope`, `:empty`, `:lang`, `:dir`,
//!   form-state `:checked`/`:disabled`/`:enabled`/`:required`/
//!   `:read-write`, forgiving `:is`/`:where`, `:not`, and
//!   `:has` with relative selectors); `@media`
//!   (width/height/orientation/color-scheme/reduced-motion,
//!   range syntax, `not`/`only`, comma lists) evaluated
//!   against [`Document::media_env`], `@supports` against the
//!   applied property set, cascade layers (`@layer` named,
//!   anonymous, nested, and statement order, with the
//!   `!important` reversal), CSS nesting (`&`, implicit
//!   descendant, nested conditional rules), and `@container`
//!   approximated against the viewport; cascade by origin
//!   tier, layer, specificity, then order; CSS custom
//!   properties (`--name`,
//!   case-sensitive, inherited) with `var()` substitution,
//!   fallbacks and cycle detection (CSS Variables 1: a cyclic or
//!   unresolvable custom property is guaranteed-invalid, and a
//!   declaration whose substitution fails is invalid at
//!   computed-value time, i.e. `unset`); declaration-level
//!   `calc()`/`min()`/`max()`/`clamp()` math (CSS Values 4
//!   type rules, mixed length-percentage sums resolved at
//!   layout; a `min`/`clamp` whose ordering needs the unknown
//!   percentage basis is dropped, not approximated); inherited text
//!   properties; box model
//!   (margin/padding/width/height/max-width/border/background/
//!   border-radius with elliptical/percentage radii, overlap
//!   scaling, and rounded overflow clipping),
//!   block layout and inline flow with word wrap, lists, tables
//!   (equal-width columns), `pre`, headings, links, plus a
//!   flex/grid subset: `flex-direction` (row/column + reverses),
//!   `flex-wrap`, `justify-content`, `align-items`/`align-self`,
//!   `gap`, `flex` grow/shrink/basis, `order`, and grid
//!   `grid-template-columns/rows` (px/%/fr/auto, `repeat()`,
//!   `minmax()` upper bound) with `grid-column` spans.
//! * Images: `<img>`/`<picture>`/`srcset` fetched as subresources
//!   (file/data/http/https, capped) and decoded with the render
//!   crate's own PNG/JPEG/GIF/WebP/BMP/PPM/SVG decoders; intrinsic
//!   aspect ratio is preserved unless CSS/attributes say otherwise.
//!   Unloaded/failed images keep an honest alt-text placeholder.
//! * Form widgets: text-like inputs, textarea, select, checkbox,
//!   radio, range, progress/meter, color, file and buttons lay out
//!   as real controls ([`Paint::Control`] + [`Layout::controls`]
//!   hit boxes) with caller-held [`FormState`]; the shell toggles,
//!   cycles, types into and (for GET forms) submits them.
//! * Links resolve against the document base and are hit-testable.
//! * Reader fallback extracts paragraphs from the parsed DOM.
//!
//! External stylesheets and scripts are fetched as subresources
//! ([`Document::load_external_stylesheets`], [`fetch_subresource`])
//! and `gzip`/`deflate` content-encoding is decoded by the own
//! inflate in [`crate::gzip`]. JavaScript runs in the own subset
//! interpreter in [`crate::js`].
//!
//! JS `fetch()` ([`fetch_api`]) carries a real request init:
//! method, custom headers (forbidden hop-by-hop/identity headers
//! refused), string/`URLSearchParams`/`FormData` bodies, and
//! `redirect: follow|manual|error` and `cache:` modes; the
//! `Response` exposes status/statusText/headers and resolves
//! (not rejects) on non-2xx, as in browsers. GET/HEAD
//! Fetch-API requests use the HTTP cache like navigations
//! (request `Cache-Control`, RFC 5861 stale windows and the
//! authorized-reuse exceptions all apply; ranged, conditional
//! and body-carrying requests bypass reuse).
//!
//! Cookies and the HTTP cache live in [`crate::netstate`] and are
//! wired into fetch: `Set-Cookie` is stored (including on
//! redirects), matching cookies are sent, fresh cache entries are
//! served without a network round trip and stale ones revalidate
//! with ETag/Last-Modified. Forms ([`crate::forms`]) submit real
//! GET/POST requests through the same path. Transport security
//! ([`crate::transport_security`]) is wired at the same choke
//! points: HSTS pins observed on https responses rewrite later
//! http URLs (navigations, subresources, `fetch()`, redirect
//! hops) to https before any cleartext request; `Referer` is
//! sent per the document/element/fetch-init Referrer-Policy
//! (default `strict-origin-when-cross-origin`); and
//! `X-Content-Type-Options: nosniff` blocks script/stylesheet
//! loads whose Content-Type is not a script/`text/css` essence.
//!
//! * Webfonts: `@font-face` WOFF/TTF/OTF fetched as
//!   subresources, decoded, measured and rasterized as the
//!   serving face (`Document::load_webfonts`, WEBFONTS.md).
//! * Floats/positioning: float/clear with line-box shortening
//!   and BFC containment; relative/absolute/fixed/sticky with
//!   z-index paint order.
//!
//! Honest limits (surfaced in `Document::notes`, shown in the UI):
//! dynamic pseudo-classes (`:hover`/`:focus`/`:target`) never
//! match a static render; `::before`/`::after` generate boxes
//! from string/`attr()` content only;
//! `@media` unknown features fail the query; WOFF2 webfonts
//! need Brotli and `local()` faces are
//! unresolved (WEBFONTS.md); service workers intercept controlled
//! fetches synchronously (SERVICE_WORKER.md); no transforms; flex
//! and grid are the subset above (no baseline alignment, no grid
//! areas/named lines, shrink-to-fit is estimated from text),
//! synchronous fetch. Custom properties have no `@property`
//! registration; the JS CSSOM surface (`getComputedStyle`
//! incl. `::before`/`::after`, `element.style` declaration
//! API) reads the real cascade with `!important` tiers, but
//! only modeled properties serialize. `revert` on a custom
//! property approximates as
//! `inherit`, and a substituted value that is invalid for its
//! property (e.g. `color: var(--length)`) leaves the earlier
//! cascaded value instead of unsetting. SVG images decode via
//! the render crate's
//! SVG subset (shapes/paths/gradients/use; no text/filters). Form widgets are
//! interactive and GET/POST (urlencoded) submission is wired in
//! the shell; cookies/cache are real (see above).
//! Nothing here uses a webview, C library, or external crate.

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use crate::transport_security::{
    embedding_block, nosniff_block, referrer_header, Coep, Coop, EmbedMode, NosniffKind,
    PermissionsPolicy, ReferrerPolicy, XFrameOptions,
};
use crate::url::parse_absolute;
use crate::web_security::{CspSet, ResourceKind};

pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Cap for a downloaded navigation body held in memory before
/// the shell writes it to disk (synchronous fetch; labeled).
pub const MAX_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
/// Redirect hop cap: the fetch spec's 20. Five was too few for
/// real login/SSO chains (IdP round-trips routinely exceed it);
/// a true loop still terminates here with an error. No cycle
/// detection on top of the cap: revisiting a URL after a hop
/// set a cookie is the normal login shape, not a loop.
pub const MAX_REDIRECTS: usize = 20;
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(12);

// ------------------------------------------------------------------ color

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CssColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl CssColor {
    pub const BLACK: CssColor = CssColor::rgb(0, 0, 0);
    pub const WHITE: CssColor = CssColor::rgb(255, 255, 255);
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        CssColor { r, g, b, a: 255 }
    }
    pub fn parse(s: &str) -> Option<CssColor> {
        let s = s.trim().to_ascii_lowercase();
        if s == "transparent" {
            return Some(CssColor {
                r: 0,
                g: 0,
                b: 0,
                a: 0,
            });
        }
        if let Some(hex) = s.strip_prefix('#') {
            let v = |a: u8, b: u8| -> Option<u8> {
                u8::from_str_radix(std::str::from_utf8(&[a, b]).ok()?, 16).ok()
            };
            let h = hex.as_bytes();
            return match h.len() {
                3 => Some(CssColor::rgb(
                    v(h[0], h[0])?,
                    v(h[1], h[1])?,
                    v(h[2], h[2])?,
                )),
                4 => Some(CssColor {
                    r: v(h[0], h[0])?,
                    g: v(h[1], h[1])?,
                    b: v(h[2], h[2])?,
                    a: v(h[3], h[3])?,
                }),
                6 => Some(CssColor::rgb(
                    v(h[0], h[1])?,
                    v(h[2], h[3])?,
                    v(h[4], h[5])?,
                )),
                8 => Some(CssColor {
                    r: v(h[0], h[1])?,
                    g: v(h[2], h[3])?,
                    b: v(h[4], h[5])?,
                    a: v(h[6], h[7])?,
                }),
                _ => None,
            };
        }
        // Functional notations (CSS Color 4): rgb()/rgba(),
        // hsl()/hsla() and hwb(), each in the legacy comma form
        // (`hsl(120, 100%, 25%)`) and the modern space form with
        // an optional slash alpha (`hsl(120 100% 25% / 50%)`).
        // `none` components read as zero, as the spec's missing-
        // component rule requires for these sRGB notations.
        for name in ["rgb", "rgba", "hsl", "hsla", "hwb"] {
            let Some(inner) = s
                .strip_prefix(name)
                .and_then(|x| x.strip_prefix('('))
                .and_then(|x| x.strip_suffix(')'))
            else {
                continue;
            };
            // hwb() has no legacy comma syntax (CSS Color 4
            // section 8); rgb()/hsl() accept both forms.
            if name == "hwb" && inner.contains(',') {
                return None;
            }
            let (parts, alpha) = split_color_args(inner)?;
            if parts.len() != 3 {
                return None;
            }
            let a = match alpha {
                Some(text) => parse_alpha(text)?,
                None => 255,
            };
            let to_u8 = |v: f32| (v * 255.0).round().clamp(0.0, 255.0) as u8;
            return Some(match name {
                "rgb" | "rgba" => CssColor {
                    r: parse_rgb_channel(parts[0])?,
                    g: parse_rgb_channel(parts[1])?,
                    b: parse_rgb_channel(parts[2])?,
                    a,
                },
                "hsl" | "hsla" => {
                    let (r, g, b) = hsl_to_rgb(
                        parse_hue(parts[0])?,
                        parse_percent(parts[1])?.clamp(0.0, 1.0),
                        parse_percent(parts[2])?.clamp(0.0, 1.0),
                    );
                    CssColor {
                        r: to_u8(r),
                        g: to_u8(g),
                        b: to_u8(b),
                        a,
                    }
                }
                _ => {
                    // hwb(): whiteness/blackness mix over the pure
                    // hue; at w + b >= 100% the result is the gray
                    // w / (w + b) (CSS Color 4 section 8).
                    let hue = parse_hue(parts[0])?;
                    let w = parse_percent(parts[1])?.clamp(0.0, 1.0);
                    let bl = parse_percent(parts[2])?.clamp(0.0, 1.0);
                    let (r, g, b) = if w + bl >= 1.0 {
                        let gray = w / (w + bl);
                        (gray, gray, gray)
                    } else {
                        let (r, g, b) = hsl_to_rgb(hue, 1.0, 0.5);
                        let mix = |c: f32| c * (1.0 - w - bl) + w;
                        (mix(r), mix(g), mix(b))
                    };
                    CssColor {
                        r: to_u8(r),
                        g: to_u8(g),
                        b: to_u8(b),
                        a,
                    }
                }
            });
        }
        Some(match s.as_str() {
            "black" => CssColor::rgb(0, 0, 0),
            "white" => CssColor::rgb(255, 255, 255),
            "red" => CssColor::rgb(255, 0, 0),
            "green" => CssColor::rgb(0, 128, 0),
            "blue" => CssColor::rgb(0, 0, 255),
            "navy" => CssColor::rgb(0, 0, 128),
            "teal" => CssColor::rgb(0, 128, 128),
            "gray" | "grey" => CssColor::rgb(128, 128, 128),
            "silver" => CssColor::rgb(192, 192, 192),
            "maroon" => CssColor::rgb(128, 0, 0),
            "purple" => CssColor::rgb(128, 0, 128),
            "orange" => CssColor::rgb(255, 165, 0),
            "yellow" => CssColor::rgb(255, 255, 0),
            "lime" => CssColor::rgb(0, 255, 0),
            "aqua" | "cyan" => CssColor::rgb(0, 255, 255),
            "fuchsia" | "magenta" => CssColor::rgb(255, 0, 255),
            "olive" => CssColor::rgb(128, 128, 0),
            "brown" => CssColor::rgb(165, 42, 42),
            "pink" => CssColor::rgb(255, 192, 203),
            "gold" => CssColor::rgb(255, 215, 0),
            "coral" => CssColor::rgb(255, 127, 80),
            "salmon" => CssColor::rgb(250, 128, 114),
            "khaki" => CssColor::rgb(240, 230, 140),
            "beige" => CssColor::rgb(245, 245, 220),
            "ivory" => CssColor::rgb(255, 255, 240),
            "lavender" => CssColor::rgb(230, 230, 250),
            "skyblue" => CssColor::rgb(135, 206, 235),
            "steelblue" => CssColor::rgb(70, 130, 180),
            "seagreen" => CssColor::rgb(46, 139, 87),
            "darkblue" => CssColor::rgb(0, 0, 139),
            "darkgreen" => CssColor::rgb(0, 100, 0),
            "darkgray" | "darkgrey" => CssColor::rgb(169, 169, 169),
            "lightgray" | "lightgrey" => CssColor::rgb(211, 211, 211),
            "lightblue" => CssColor::rgb(173, 216, 230),
            "whitesmoke" => CssColor::rgb(245, 245, 245),
            "rebeccapurple" => CssColor::rgb(102, 51, 153),
            _ => return None,
        })
    }
}

/// Split a color function's arguments into its three components
/// and optional alpha. Legacy comma syntax (`10, 20, 30, 0.5`)
/// and modern space syntax (`10 20 30 / 50%`) are both accepted;
/// mixing them (commas with a slash, or a fourth space-separated
/// component) is invalid, as in browsers.
fn split_color_args(inner: &str) -> Option<(Vec<&str>, Option<&str>)> {
    if inner.contains(',') {
        if inner.contains('/') {
            return None;
        }
        let parts: Vec<&str> = inner.split(',').map(|p| p.trim()).collect();
        if parts
            .iter()
            .any(|p| p.is_empty() || p.contains(char::is_whitespace))
        {
            return None;
        }
        match parts.len() {
            3 => Some((parts, None)),
            4 => Some((parts[..3].to_vec(), Some(parts[3]))),
            _ => None,
        }
    } else {
        let (main, alpha) = match inner.split_once('/') {
            Some((main, alpha)) => {
                let alpha = alpha.trim();
                if alpha.is_empty() || alpha.contains(char::is_whitespace) {
                    return None;
                }
                (main, Some(alpha))
            }
            None => (inner, None),
        };
        let parts: Vec<&str> = main.split_whitespace().collect();
        (parts.len() == 3).then_some((parts, alpha))
    }
}

/// One rgb() channel: a 0-255 number, a percentage, or `none`.
fn parse_rgb_channel(text: &str) -> Option<u8> {
    if text == "none" {
        return Some(0);
    }
    let value = if let Some(pct) = text.strip_suffix('%') {
        pct.parse::<f32>().ok()? * 2.55
    } else {
        text.parse::<f32>().ok()?
    };
    value
        .is_finite()
        .then(|| value.round().clamp(0.0, 255.0) as u8)
}

/// Alpha: a 0-1 number, a percentage, or `none` (fully
/// transparent, per the missing-component rule).
fn parse_alpha(text: &str) -> Option<u8> {
    if text == "none" {
        return Some(0);
    }
    let value = if let Some(pct) = text.strip_suffix('%') {
        pct.parse::<f32>().ok()? * 2.55
    } else {
        text.parse::<f32>().ok()? * 255.0
    };
    value
        .is_finite()
        .then(|| value.round().clamp(0.0, 255.0) as u8)
}

/// A percentage component as a fraction (`50%` -> 0.5), or `none`
/// as zero. Bare numbers are invalid here: hsl()/hwb() require
/// percentages for saturation/lightness/whiteness/blackness.
fn parse_percent(text: &str) -> Option<f32> {
    if text == "none" {
        return Some(0.0);
    }
    let value: f32 = text.strip_suffix('%')?.parse().ok()?;
    value.is_finite().then_some(value / 100.0)
}

/// A hue angle in degrees, wrapped into [0, 360): a bare number
/// (degrees) or an angle with a deg/grad/rad/turn unit, or `none`.
fn parse_hue(text: &str) -> Option<f32> {
    if text == "none" {
        return Some(0.0);
    }
    let (number, factor) = if let Some(n) = text.strip_suffix("deg") {
        (n, 1.0)
    } else if let Some(n) = text.strip_suffix("grad") {
        (n, 0.9)
    } else if let Some(n) = text.strip_suffix("rad") {
        (n, 180.0 / std::f32::consts::PI)
    } else if let Some(n) = text.strip_suffix("turn") {
        (n, 360.0)
    } else {
        (text, 1.0)
    };
    let degrees: f32 = number.parse::<f32>().ok()? * factor;
    degrees.is_finite().then(|| degrees.rem_euclid(360.0))
}

/// HSL to sRGB components in [0, 1] (CSS Color 4 section 7):
/// hue in degrees [0, 360), saturation/lightness in [0, 1].
fn hsl_to_rgb(hue: f32, saturation: f32, lightness: f32) -> (f32, f32, f32) {
    let chroma = (1.0 - (2.0 * lightness - 1.0).abs()) * saturation;
    let segment = hue / 60.0;
    let x = chroma * (1.0 - (segment % 2.0 - 1.0).abs());
    let (r, g, b) = match segment {
        s if s < 1.0 => (chroma, x, 0.0),
        s if s < 2.0 => (x, chroma, 0.0),
        s if s < 3.0 => (0.0, chroma, x),
        s if s < 4.0 => (0.0, x, chroma),
        s if s < 5.0 => (x, 0.0, chroma),
        _ => (chroma, 0.0, x),
    };
    let m = lightness - chroma / 2.0;
    (r + m, g + m, b + m)
}

// ------------------------------------------------------------------ DOM

#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Element(Element),
    Text(String),
}

/// Element at a child-index DOM path (the addressing JS
/// handles and layout hits share), if it exists.
pub fn element_at_path<'a>(root: &'a Element, path: &[usize]) -> Option<&'a Element> {
    let mut current = root;
    for &index in path {
        match current.children.get(index) {
            Some(Node::Element(el)) => current = el,
            _ => return None,
        }
    }
    Some(current)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Element {
    pub tag: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Element {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn has_class(&self, class: &str) -> bool {
        self.attr("class")
            .map(|c| c.split_whitespace().any(|x| x == class))
            .unwrap_or(false)
    }
    pub fn text_content(&self) -> String {
        let mut out = String::new();
        collect_text(self, &mut out);
        out
    }
    pub(crate) fn find_first<'a>(&'a self, tag: &str) -> Option<&'a Element> {
        // Iterative pre-order (explicit stack): DOM walks
        // must not recurse on hostile tree depth.
        let mut stack: Vec<&Element> = vec![self];
        while let Some(el) = stack.pop() {
            if el.tag == tag {
                return Some(el);
            }
            for child in el.children.iter().rev() {
                if let Node::Element(child_el) = child {
                    stack.push(child_el);
                }
            }
        }
        None
    }
    pub(crate) fn count_tag(&self, tag: &str) -> usize {
        let mut n = 0usize;
        let mut stack: Vec<&Element> = vec![self];
        while let Some(el) = stack.pop() {
            n += usize::from(el.tag == tag);
            for child in &el.children {
                if let Node::Element(child_el) = child {
                    stack.push(child_el);
                }
            }
        }
        n
    }
}

fn collect_text(el: &Element, out: &mut String) {
    // Iterative pre-order; script/style subtrees excluded.
    let mut stack: Vec<&Node> = el.children.iter().rev().collect();
    while let Some(node) = stack.pop() {
        match node {
            Node::Text(t) => out.push_str(t),
            Node::Element(e) => {
                if !matches!(e.tag.as_str(), "script" | "style") {
                    stack.extend(e.children.iter().rev());
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Document {
    pub root: Element,
    pub title: String,
    /// URL relative links resolve against (`<base href>` wins).
    pub base_url: String,
    pub source_url: String,
    pub stylesheets: Vec<StyleSheet>,
    /// Honest engine-limit notes for this page (scripts ignored...).
    pub notes: Vec<String>,
    pub script_count: usize,
    pub image_count: usize,
    /// Decoded images keyed by resolved URL, filled by
    /// [`Document::load_images`]. Layout reads intrinsic sizes and
    /// pixels from here; missing entries render as placeholders.
    pub images: HashMap<String, Arc<render::Image>>,
    /// Images that were attempted and failed (resolved URL ->
    /// short reason), so placeholders/notes can say why.
    pub image_errors: HashMap<String, String>,
    /// Fetched+decoded webfonts, filled by
    /// [`Document::load_webfonts`]. `Paint::Text` carries an
    /// index into this vec. Document-scoped, never persisted.
    pub webfonts: Vec<crate::webfonts::LoadedFace>,
    /// Webfont faces that were attempted and failed (family ->
    /// short reason), so the page note can say why text fell
    /// back. WOFF2-only and `local()`-only faces land here.
    pub webfont_errors: Vec<(String, String)>,
    /// Environment `@media` rules evaluate against. The shell
    /// updates this from the real canvas size + theme before
    /// layout (`set_media_env`); headless callers get the
    /// desktop-light default.
    pub media_env: MediaEnv,
    /// Enforced Content Security Policies (meta policies from
    /// parse, header policies via
    /// [`Document::apply_csp_headers`]). Every subresource
    /// load, inline script/style, and form submission checks
    /// this set; see [`crate::web_security`].
    pub csp: CspSet,
    /// Referrer policy for loads this document issues
    /// (`<meta name="referrer">` at parse, `Referrer-Policy`
    /// header via [`Document::apply_response_security_headers`];
    /// header wins over meta, as in browsers). Default
    /// `strict-origin-when-cross-origin`.
    pub referrer_policy: ReferrerPolicy,
    /// The `Referer` value this document was navigated with
    /// (`document.referrer`); empty for typed/bookmark loads
    /// and policy-suppressed navigations. Set by the shell
    /// from the actual navigation, never by page content.
    pub referrer: String,
    /// `Cross-Origin-Opener-Policy` from the document
    /// response (header only; no meta equivalent exists).
    pub coop: Coop,
    /// `Cross-Origin-Embedder-Policy` from the document
    /// response. Enforced on cross-origin subresource use
    /// via [`Document::embedding_block_for`].
    pub coep: Coep,
    /// `Permissions-Policy` from the document response.
    pub permissions_policy: PermissionsPolicy,
    /// `X-Frame-Options` from the document response, when
    /// a valid value arrived.
    pub x_frame_options: Option<XFrameOptions>,
}

impl Document {
    /// Set the `@media` environment (viewport CSS px + color
    /// scheme). Call before layout when the canvas or theme
    /// changes; media-guarded rules re-evaluate on next layout.
    pub fn set_media_env(&mut self, width: f32, height: f32, dark: bool) {
        self.media_env.width = width.max(1.0);
        self.media_env.height = height.max(1.0);
        self.media_env.dark = dark;
    }

    /// Set the `resolution` media feature / `devicePixelRatio`
    /// (device px per CSS px; the shell passes page zoom).
    pub fn set_media_resolution(&mut self, dppx: f32) {
        if dppx.is_finite() && dppx > 0.0 {
            self.media_env.resolution_dppx = dppx;
        }
    }

    /// Attach `Content-Security-Policy` response headers and
    /// re-apply the parts of policy that act on already-parsed
    /// content: a `<base href>` the policy forbids is undone,
    /// inline `<style>` blocks the policy forbids are dropped
    /// from the cascade, and inline event-handler/style
    /// attributes the policy forbids are stripped. Call
    /// before loading subresources or running scripts.
    /// Returns the number of enforced header policies added.
    pub fn apply_csp_headers(&mut self, headers: &[(String, String)]) -> usize {
        let added = self.csp.add_from_headers(headers);
        if added > 0 {
            self.enforce_csp_on_dom();
        }
        added
    }

    /// Attach response security headers before subresources
    /// or scripts run: CSP (as [`Document::apply_csp_headers`])
    /// plus `Referrer-Policy` (overrides any
    /// `<meta name="referrer">` policy from parse), COOP,
    /// COEP, `Permissions-Policy`, and `X-Frame-Options`.
    /// HSTS is handled in the fetch layer itself (it must
    /// apply to redirect hops and non-document responses
    /// too). Returns the number of enforced CSP header
    /// policies.
    pub fn apply_response_security_headers(&mut self, headers: &[(String, String)]) -> usize {
        if let Some(policy) = ReferrerPolicy::from_headers(headers) {
            self.referrer_policy = policy;
        }
        self.coop = Coop::from_headers(headers);
        self.coep = Coep::from_headers(headers);
        self.permissions_policy = PermissionsPolicy::from_headers(headers);
        self.x_frame_options = XFrameOptions::from_headers(headers);
        self.apply_csp_headers(headers)
    }

    /// `window.isSecureContext` for this document.
    pub fn is_secure_context(&self) -> bool {
        crate::transport_security::is_secure_context_url(&self.source_url)
    }

    /// `window.crossOriginIsolated` for this document:
    /// secure context + COOP `same-origin` + COEP
    /// `require-corp`/`credentialless`.
    pub fn cross_origin_isolated(&self) -> bool {
        crate::transport_security::cross_origin_isolated(&self.source_url, self.coop, self.coep)
    }

    /// CORP/COEP decision for a fetched subresource of
    /// this document: `Some(reason)` means the response
    /// must not be used (not applied, executed, or
    /// decoded). Callers check before use; the bytes were
    /// already downloaded by the synchronous fetch layer.
    pub fn embedding_block_for(
        &self,
        resource_url: &str,
        response_headers: &[(String, String)],
        mode: EmbedMode,
    ) -> Option<String> {
        embedding_block(
            &self.source_url,
            self.coep,
            resource_url,
            response_headers,
            mode,
        )
    }

    /// Framing decision for this document under the given
    /// ancestor chain (empty = top-level). CSP
    /// `frame-ancestors` takes precedence over
    /// `X-Frame-Options`. No iframe model enforces this
    /// yet; it is the evaluated decision, labeled as such.
    pub fn framing_block(&self, ancestors: &[&str]) -> Option<String> {
        crate::transport_security::framing_block(
            &self.source_url,
            &self.csp,
            self.x_frame_options,
            ancestors,
        )
    }

    /// Re-apply current CSP to parsed DOM/cascade (base URI,
    /// inline style elements, inline handler/style attrs).
    pub fn enforce_csp_on_dom(&mut self) {
        if self.csp.is_empty() {
            return;
        }
        if self.base_url != self.source_url
            && !self.csp.allows_url(
                ResourceKind::BaseUri,
                &self.source_url.clone(),
                &self.base_url.clone(),
                None,
            )
        {
            self.base_url = self.source_url.clone();
            self.notes
                .push("Content Security Policy blocked the page <base> URL".into());
        }
        // Rebuild inline sheets under policy (external sheets
        // are (re)loaded by load_external_stylesheets, which
        // checks each URL; sheets already fetched before a
        // header policy arrived are dropped here and refetched
        // under policy by that call).
        let mut sheets = Vec::new();
        collect_styles_csp(&self.root, &self.csp, &mut sheets);
        self.stylesheets = sheets;
        strip_csp_forbidden_attrs(&mut self.root, &self.csp);
    }

    /// All `@font-face` rules from inline + external sheets.
    pub fn font_faces(&self) -> Vec<crate::webfonts::FontFace> {
        self.stylesheets
            .iter()
            .flat_map(|sheet| sheet.font_faces.iter().cloned())
            .collect()
    }

    fn refresh_font_note(&mut self) {
        self.notes
            .retain(|note| !note.contains("@font-face") && !note.contains("webfont(s)"));
        let declared: usize = self
            .stylesheets
            .iter()
            .map(|sheet| sheet.font_faces.len())
            .sum();
        if declared == 0 {
            return;
        }
        let loaded = self.webfonts.len();
        let failed = self.webfont_errors.len();
        if loaded == 0 && failed == 0 {
            self.notes.push(format!(
                "{declared} @font-face webfont(s) declared: fetched on load (fallback font stack until then)"
            ));
        } else if failed == 0 {
            self.notes
                .push(format!("{loaded} webfont(s) loaded and decoded"));
        } else {
            let reasons: Vec<String> = self
                .webfont_errors
                .iter()
                .take(3)
                .map(|(family, why)| format!("{family}: {why}"))
                .collect();
            self.notes.push(format!(
                "{loaded} webfont(s) loaded, {failed} could not be loaded (fallback stack used; {})",
                reasons.join("; ")
            ));
        }
    }

    /// Best loaded webfont for a computed style + codepoint:
    /// first family in the stack with a matching loaded face
    /// (weight/style/unicode-range scoring), returned as an
    /// index into [`Document::webfonts`].
    pub fn loaded_face_for(
        &self,
        families: &[String],
        bold: bool,
        italic: bool,
        ch: char,
    ) -> Option<usize> {
        if self.webfonts.is_empty() || families.is_empty() {
            return None;
        }
        let weight = if bold { 700 } else { 400 };
        for family in families {
            let best = self
                .webfonts
                .iter()
                .enumerate()
                .filter(|(_, loaded)| loaded.face.matches(family, weight, italic, ch))
                .min_by_key(|(_, loaded)| loaded.face.score(weight, italic));
            if let Some((index, _)) = best {
                return Some(index);
            }
        }
        None
    }

    pub fn body(&self) -> &Element {
        self.root.find_first("body").unwrap_or(&self.root)
    }
    pub fn plain_text(&self) -> String {
        collapse_ws(&self.body().text_content())
    }
    /// (link text, resolved URL) for every anchor with an href.
    pub fn links(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        collect_links(self.body(), &self.base_url, &mut out);
        out
    }
    /// Reader fallback: paragraphs from the DOM, chrome subtrees
    /// (nav/header/footer/aside/form) dropped.
    pub fn reader_paragraphs(&self) -> Vec<String> {
        let mut out = Vec::new();
        collect_reader(self, &[self.body()], &ComputedStyle::default(), &mut out);
        if out.is_empty() {
            let text = self.plain_text();
            if !text.is_empty() {
                out.push(text);
            }
        }
        out
    }
    /// Fetch `<link rel=stylesheet>` subresources and rebuild the
    /// stylesheet list in document order (external and `<style>`
    /// interleaved as authored). Caps: 16 sheets, 512 KiB each.
    /// Returns (loaded, failed). Call before running scripts.
    pub fn load_external_stylesheets(&mut self) -> (usize, usize) {
        enum SheetSource {
            // (css, media, nonce)
            Inline(String, Option<String>, Option<String>),
            // (url, media, nonce, integrity, element referrer policy)
            External(
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                Option<ReferrerPolicy>,
            ),
        }
        fn walk(el: &Element, base: &str, out: &mut Vec<SheetSource>) {
            if el.tag == "style" {
                out.push(SheetSource::Inline(
                    el.text_content(),
                    el.attr("media").map(|m| m.to_string()),
                    el.attr("nonce").map(|n| n.to_string()),
                ));
            } else if el.tag == "link"
                && el
                    .attr("rel")
                    .map(|r| r.to_ascii_lowercase().contains("stylesheet"))
                    .unwrap_or(false)
            {
                if let Some(href) = el.attr("href") {
                    if let Some(url) = resolve_url(base, href) {
                        out.push(SheetSource::External(
                            url,
                            el.attr("media").map(|m| m.to_string()),
                            el.attr("nonce").map(|n| n.to_string()),
                            el.attr("integrity").map(|i| i.to_string()),
                            element_referrer_policy(el),
                        ));
                    }
                }
            }
            for child in &el.children {
                if let Node::Element(e) = child {
                    walk(e, base, out);
                }
            }
        }
        // Expand one parsed sheet: its `@import`s are fetched and
        // placed before it (imported rules come first in the
        // cascade), recursively, with a depth cap and a visited
        // set so import cycles terminate.
        #[allow(clippy::too_many_arguments)]
        fn expand(
            mut sheet: StyleSheet,
            base: &str,
            source_url: &str,
            csp: &CspSet,
            coep: Coep,
            referrer_policy: ReferrerPolicy,
            depth: usize,
            visited: &mut Vec<String>,
            sheets: &mut Vec<StyleSheet>,
            loaded: &mut usize,
            failed: &mut usize,
        ) {
            let imports = std::mem::take(&mut sheet.imports);
            let mut imported_sheets: Vec<StyleSheet> = Vec::new();
            if depth < 4 {
                for import in imports {
                    // A false supports() condition means the
                    // import is never fetched.
                    if let Some(supports) = &import.supports {
                        if !supports_condition(supports) {
                            continue;
                        }
                    }
                    let Some(url) = resolve_url(base, &import.href) else {
                        *failed += 1;
                        continue;
                    };
                    // The same URL may legitimately import into
                    // different layers; cycles still terminate
                    // via the depth cap.
                    let visit_key = format!("{url}\0{:?}", import.layer);
                    if visited.contains(&visit_key) || sheets.len() + imported_sheets.len() >= 32 {
                        continue;
                    }
                    visited.push(visit_key);
                    // @import is a stylesheet load of the
                    // document: CSP style-src + mixed content
                    // apply exactly as for <link>.
                    let url = hsts_upgraded_url(&url);
                    let url = match csp.check_load(ResourceKind::StyleElem, source_url, &url, None)
                    {
                        Ok(url) => url,
                        Err(_) => {
                            *failed += 1;
                            continue;
                        }
                    };
                    match fetch_subresource_with_referrer(&url, source_url, referrer_policy) {
                        Ok(fetched)
                            if fetched.body.len() <= 512 * 1024
                                && nosniff_block(&fetched.headers, NosniffKind::Style)
                                    .is_none()
                                && embedding_block(
                                    source_url,
                                    coep,
                                    &fetched.final_url,
                                    &fetched.headers,
                                    EmbedMode::NoCors,
                                )
                                .is_none() =>
                        {
                            let mut imported = parse_css(&fetched.body);
                            imported.base_url = Some(fetched.final_url.clone());
                            *loaded += 1;
                            let mut sub_sheets: Vec<StyleSheet> = Vec::new();
                            expand(
                                imported,
                                &fetched.final_url.clone(),
                                source_url,
                                csp,
                                coep,
                                referrer_policy,
                                depth + 1,
                                visited,
                                &mut sub_sheets,
                                loaded,
                                failed,
                            );
                            // The import's media condition and
                            // layer wrap the whole imported sheet,
                            // including its own imports.
                            for sub in &mut sub_sheets {
                                if let Some(media) = &import.media {
                                    sub.apply_media(&parse_media_query_list(media));
                                }
                                if let Some(prefix) = &import.layer {
                                    for rule in &mut sub.rules {
                                        let mut path = prefix.clone();
                                        path.extend(rule.layer.take().unwrap_or_default());
                                        rule.layer = Some(path);
                                    }
                                    for path in &mut sub.layer_order {
                                        let mut prefixed = prefix.clone();
                                        prefixed.extend(path.drain(..));
                                        *path = prefixed;
                                    }
                                }
                            }
                            // The imported sheet's layers take
                            // their place in the importing sheet's
                            // layer order at the @import point
                            // (so a preceding `@layer a;` statement
                            // still orders before them), and the
                            // sub-sheets carry no order of their
                            // own into the global comparison.
                            let mut insert_at =
                                import.layer_order_index.min(sheet.layer_order.len());
                            for sub in &mut sub_sheets {
                                for path in std::mem::take(&mut sub.layer_order) {
                                    if !sheet.layer_order.contains(&path) {
                                        sheet.layer_order.insert(insert_at, path);
                                        insert_at += 1;
                                    }
                                }
                            }
                            imported_sheets.extend(sub_sheets);
                        }
                        _ => *failed += 1,
                    }
                }
            }
            sheets.extend(imported_sheets);
            sheets.push(sheet);
        }
        let mut sources = Vec::new();
        walk(&self.root.clone(), &self.base_url.clone(), &mut sources);
        let has_external = sources
            .iter()
            .any(|s| matches!(s, SheetSource::External(..)));
        let has_imports = sources.iter().any(|s| match s {
            SheetSource::Inline(css, ..) => css.to_ascii_lowercase().contains("@import"),
            SheetSource::External(..) => false,
        });
        if !has_external && !has_imports {
            return (0, 0);
        }
        let mut sheets = Vec::new();
        let (mut loaded, mut failed) = (0usize, 0usize);
        let mut visited: Vec<String> = Vec::new();
        for source in sources {
            match source {
                SheetSource::Inline(css, media, nonce) => {
                    if !self
                        .csp
                        .allows_inline(ResourceKind::StyleElem, nonce.as_deref(), &css)
                    {
                        failed += 1;
                        continue;
                    }
                    let mut sheet = parse_css(&css);
                    if let Some(media) = &media {
                        sheet.apply_media(&parse_media_query_list(media));
                    }
                    let base = self.base_url.clone();
                    let source_url = self.source_url.clone();
                    let csp = self.csp.clone();
                    expand(
                        sheet,
                        &base,
                        &source_url,
                        &csp,
                        self.coep,
                        self.referrer_policy,
                        0,
                        &mut visited,
                        &mut sheets,
                        &mut loaded,
                        &mut failed,
                    );
                }
                SheetSource::External(url, media, nonce, integrity, element_policy) => {
                    if loaded + failed >= 16 {
                        failed += 1;
                        continue;
                    }
                    let url = hsts_upgraded_url(&url);
                    let url = match self.csp.check_load(
                        ResourceKind::StyleElem,
                        &self.source_url.clone(),
                        &url,
                        nonce.as_deref(),
                    ) {
                        Ok(url) => url,
                        Err(_) => {
                            failed += 1;
                            continue;
                        }
                    };
                    let policy = element_policy.unwrap_or(self.referrer_policy);
                    match fetch_subresource_with_referrer(&url, &self.source_url.clone(), policy) {
                        Ok(fetched)
                            if fetched.body.len() <= 512 * 1024
                                && nosniff_block(&fetched.headers, NosniffKind::Style)
                                    .is_none()
                                && self
                                    .embedding_block_for(
                                        &fetched.final_url,
                                        &fetched.headers,
                                        EmbedMode::NoCors,
                                    )
                                    .is_none()
                                && integrity.as_deref().is_none_or(|i| {
                                    crate::web_security::verify_integrity(i, &fetched.bytes).is_ok()
                                }) =>
                        {
                            let mut sheet = parse_css(&fetched.body);
                            // Relative @font-face sources resolve
                            // against the sheet URL (final URL
                            // after redirects), not the document.
                            sheet.base_url = Some(fetched.final_url.clone());
                            if let Some(media) = &media {
                                sheet.apply_media(&parse_media_query_list(media));
                            }
                            loaded += 1;
                            let source_url = self.source_url.clone();
                            let csp = self.csp.clone();
                            expand(
                                sheet,
                                &fetched.final_url.clone(),
                                &source_url,
                                &csp,
                                self.coep,
                                self.referrer_policy,
                                0,
                                &mut visited,
                                &mut sheets,
                                &mut loaded,
                                &mut failed,
                            );
                        }
                        _ => failed += 1,
                    }
                }
            }
        }
        self.stylesheets = sheets;
        self.refresh_font_note();
        self.notes
            .retain(|note| !note.contains("external stylesheet"));
        if loaded > 0 {
            self.notes
                .push(format!("{loaded} external stylesheet(s) loaded"));
        }
        if failed > 0 {
            self.notes.push(format!(
                "{failed} external stylesheet(s) could not be loaded"
            ));
        }
        (loaded, failed)
    }

    /// Fetch and decode `<img>`/`<picture>` subresources.
    /// Caps: 32 images, 8 MiB encoded each, 4096x4096 decoded.
    /// Failures are recorded in `image_errors` and keep the alt
    /// placeholder; nothing is faked. Returns (loaded, failed).
    pub fn load_images(&mut self) -> (usize, usize) {
        let mut urls: Vec<(String, Option<ReferrerPolicy>)> = Vec::new();
        collect_image_urls(&self.root, &self.base_url, &mut urls);
        urls.dedup_by(|a, b| a.0 == b.0);
        let (mut loaded, mut failed) = (0usize, 0usize);
        for (url, element_policy) in urls {
            if self.images.contains_key(&url) {
                loaded += 1;
                continue;
            }
            if loaded + failed >= 32 {
                self.image_errors
                    .insert(url, "image cap (32) reached".into());
                failed += 1;
                continue;
            }
            // CSP img-src + mixed content (passive http images
            // on https pages auto-upgrade; the upgraded URL is
            // fetched, the authored URL stays the map key).
            let check_url = hsts_upgraded_url(&url);
            let fetch_url = match self.csp.check_load(
                ResourceKind::Img,
                &self.source_url.clone(),
                &check_url,
                None,
            ) {
                Ok(u) => u,
                Err(e) => {
                    self.image_errors.insert(url, e);
                    failed += 1;
                    continue;
                }
            };
            let policy = element_policy.unwrap_or(self.referrer_policy);
            match fetch_binary_fetched_with_referrer(
                &fetch_url,
                Some(&self.source_url.clone()),
                policy,
            ) {
                Ok(fetched) => {
                    if let Some(reason) = self.embedding_block_for(
                        &fetched.final_url,
                        &fetched.headers,
                        EmbedMode::NoCors,
                    ) {
                        self.image_errors.insert(url, reason);
                        failed += 1;
                        continue;
                    }
                    match render::decode_image(&fetched.bytes) {
                        Ok(img) if img.width <= 4096 && img.height <= 4096 => {
                            // Downscale huge decodes so layout/paint stay
                            // cheap; aspect is preserved by thumbnail().
                            let img = if img.width > 1600 || img.height > 1600 {
                                img.thumbnail(1600, 1600)
                            } else {
                                img
                            };
                            self.images.insert(url, Arc::new(img));
                            loaded += 1;
                        }
                        Ok(_) => {
                            self.image_errors
                                .insert(url, "image larger than 4096x4096".into());
                            failed += 1;
                        }
                        Err(e) => {
                            self.image_errors.insert(url, e.to_string());
                            failed += 1;
                        }
                    }
                }
                Err(e) => {
                    self.image_errors.insert(url, e.to_string());
                    failed += 1;
                }
            }
        }
        self.notes.retain(|note| !note.contains("image(s)"));
        if loaded > 0 {
            self.notes
                .push(format!("{loaded} image(s) loaded and decoded"));
        }
        if failed > 0 {
            self.notes.push(format!(
                "{failed} image(s) could not be loaded (alt text shown)"
            ));
        }
        (loaded, failed)
    }

    /// Fetch and decode `@font-face` webfonts (WOFF/TTF/OTF).
    /// Sources are tried in decodable-first rank order
    /// (`FontFace::sources_by_preference`) through the binary
    /// subresource path, so cookies, HTTP cache and third-party
    /// rules apply exactly as for images. Relative sources
    /// resolve against their stylesheet's URL. Caps: 16 faces,
    /// 2 MiB encoded each (decoded cap in `webfonts`).
    /// `local(...)`-only and WOFF2-only faces fail honestly
    /// into `webfont_errors`; text keeps the fallback stack.
    /// Call after `load_external_stylesheets`. Returns
    /// (loaded, failed). Idempotent: already-loaded faces and
    /// recorded failures are not retried.
    pub fn load_webfonts(&mut self) -> (usize, usize) {
        use crate::webfonts::{decode_to_sfnt, LoadedFace, MAX_WEBFONTS, MAX_WEBFONT_BYTES};
        // (face, base) pairs in declaration order.
        let declared: Vec<(crate::webfonts::FontFace, String)> = self
            .stylesheets
            .iter()
            .flat_map(|sheet| {
                let base = sheet
                    .base_url
                    .clone()
                    .unwrap_or_else(|| self.base_url.clone());
                sheet
                    .font_faces
                    .iter()
                    .cloned()
                    .map(move |face| (face, base.clone()))
            })
            .collect();
        let (mut loaded, mut failed) = (0usize, 0usize);
        for (face, base) in declared {
            let already = self.webfonts.iter().any(|l| l.face == face)
                || self
                    .webfont_errors
                    .iter()
                    .any(|(family, _)| family == &face.family);
            if already {
                continue;
            }
            if loaded + failed >= MAX_WEBFONTS {
                self.webfont_errors.push((
                    face.family.clone(),
                    format!("webfont cap ({MAX_WEBFONTS}) reached"),
                ));
                failed += 1;
                continue;
            }
            let mut last_error = "no usable source".to_string();
            let mut done = false;
            for source in face.sources_by_preference() {
                if let Some(local) = &source.local {
                    last_error = format!("local({local}) is not resolved against system fonts yet");
                    continue;
                }
                let Some(raw_url) = &source.url else { continue };
                let url_path = raw_url.split(['?', '#']).next().unwrap_or(raw_url);
                if source.format.as_deref() == Some("woff2")
                    || url_path.to_ascii_lowercase().ends_with(".woff2")
                {
                    last_error =
                        "WOFF2 needs a Brotli decoder, which the engine does not have yet (WEBFONTS.md)"
                            .into();
                    continue;
                }
                let Some(url) = resolve_url(&base, raw_url) else {
                    last_error = format!("source URL {raw_url} is not loadable");
                    continue;
                };
                let lower = url.to_ascii_lowercase();
                if !(lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("file://")
                    || lower.starts_with("data:"))
                {
                    last_error = "only http/https/file/data font sources load".into();
                    continue;
                }
                let url = hsts_upgraded_url(&url);
                let url = match self.csp.check_load(
                    ResourceKind::Font,
                    &self.source_url.clone(),
                    &url,
                    None,
                ) {
                    Ok(u) => u,
                    Err(e) => {
                        last_error = e;
                        continue;
                    }
                };
                match fetch_binary_fetched_with_referrer(
                    &url,
                    Some(&self.source_url.clone()),
                    self.referrer_policy,
                ) {
                    Ok(fetched) => {
                        let final_url = fetched.final_url.clone();
                        let bytes = &fetched.bytes;
                        // Webfonts load in CORS mode in
                        // browsers: a cross-origin font needs
                        // Access-Control-Allow-Origin (which
                        // also satisfies COEP); CORP alone
                        // does not approve a font.
                        if let Some(reason) = self.embedding_block_for(
                            &fetched.final_url,
                            &fetched.headers,
                            EmbedMode::Cors,
                        ) {
                            last_error = reason;
                            continue;
                        }
                        if bytes.len() > MAX_WEBFONT_BYTES {
                            last_error = format!(
                                "font is {} bytes, over the {MAX_WEBFONT_BYTES}-byte cap",
                                bytes.len()
                            );
                            continue;
                        }
                        match decode_to_sfnt(&bytes).and_then(|(sfnt, format)| {
                            crabby_text::Font::load(sfnt)
                                .map(|font| (font, format))
                                .map_err(|e| format!("font parse failed: {e:?}"))
                        }) {
                            Ok((font, format)) => {
                                let shown_url = if final_url.len() > 120 {
                                    format!("{}...", &final_url[..120])
                                } else {
                                    final_url
                                };
                                self.webfonts.push(LoadedFace {
                                    face: face.clone(),
                                    font: Arc::new(font),
                                    source_url: shown_url,
                                    format,
                                });
                                loaded += 1;
                                done = true;
                                break;
                            }
                            Err(e) => last_error = e,
                        }
                    }
                    Err(e) => last_error = e.to_string(),
                }
            }
            if !done {
                self.webfont_errors.push((face.family.clone(), last_error));
                failed += 1;
            }
        }
        self.refresh_font_note();
        (loaded, failed)
    }

    /// Decoded image for an `<img>` element, if loaded.
    pub fn image_for(&self, el: &Element) -> Option<Arc<render::Image>> {
        let url = image_url_for(el, &self.base_url)?;
        self.images.get(&url).cloned()
    }

    pub fn from_plain_text(text: &str, source_url: &str) -> Document {
        let html = format!(
            "<html><head><title>{}</title></head><body><pre>{}</pre></body></html>",
            escape_html(source_url),
            escape_html(text)
        );
        parse_html(&html, source_url)
    }
}

fn collect_links(el: &Element, base: &str, out: &mut Vec<(String, String)>) {
    if el.tag == "a" {
        if let Some(href) = el.attr("href") {
            if let Some(url) = resolve_url(base, href) {
                out.push((collapse_ws(&el.text_content()), url));
            }
        }
    }
    for child in &el.children {
        if let Node::Element(e) = child {
            collect_links(e, base, out);
        }
    }
}

fn collect_reader(
    doc: &Document,
    path: &[&Element],
    parent: &ComputedStyle,
    out: &mut Vec<String>,
) {
    let el = path.last().unwrap();
    let style = computed_style(doc, path, parent);
    if style.display == Display::None {
        return;
    }
    if matches!(
        el.tag.as_str(),
        "script" | "style" | "nav" | "header" | "footer" | "aside" | "form" | "noscript"
    ) {
        return;
    }
    if matches!(
        el.tag.as_str(),
        "p" | "h1" | "h2" | "h3" | "h4" | "li" | "blockquote" | "pre"
    ) {
        let text = collapse_ws(&el.text_content());
        if text.chars().count() >= 2 {
            out.push(text);
        }
        return;
    }
    for child in &el.children {
        if let Node::Element(e) = child {
            let mut child_path: Vec<&Element> = path.to_vec();
            child_path.push(e);
            collect_reader(doc, &child_path, &style, out);
        }
    }
}

pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Decode HTML entities: common named, decimal and hex numeric.
/// Unknown entities are left as typed.
pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let Some(semi) = tail.find(';').filter(|&i| i <= 12) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let name = &tail[1..semi];
        let decoded: Option<String> =
            if let Some(hex) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
                u32::from_str_radix(hex, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string())
            } else if let Some(dec) = name.strip_prefix('#') {
                dec.parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string())
            } else {
                Some(
                    match name {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "quot" => "\"",
                        "apos" => "'",
                        "nbsp" => "\u{00a0}",
                        "copy" => "\u{00a9}",
                        "reg" => "\u{00ae}",
                        "trade" => "\u{2122}",
                        "hellip" => "\u{2026}",
                        "mdash" => "\u{2014}",
                        "ndash" => "\u{2013}",
                        "lsquo" => "\u{2018}",
                        "rsquo" => "\u{2019}",
                        "ldquo" => "\u{201c}",
                        "rdquo" => "\u{201d}",
                        "laquo" => "\u{00ab}",
                        "raquo" => "\u{00bb}",
                        "middot" => "\u{00b7}",
                        "bull" => "\u{2022}",
                        "deg" => "\u{00b0}",
                        "plusmn" => "\u{00b1}",
                        "times" => "\u{00d7}",
                        "divide" => "\u{00f7}",
                        "frac12" => "\u{00bd}",
                        "eacute" => "\u{00e9}",
                        "egrave" => "\u{00e8}",
                        "agrave" => "\u{00e0}",
                        "ccedil" => "\u{00e7}",
                        "uuml" => "\u{00fc}",
                        "ouml" => "\u{00f6}",
                        "auml" => "\u{00e4}",
                        "szlig" => "\u{00df}",
                        "euro" => "\u{20ac}",
                        "pound" => "\u{00a3}",
                        "yen" => "\u{00a5}",
                        "cent" => "\u{00a2}",
                        "sect" => "\u{00a7}",
                        "para" => "\u{00b6}",
                        "larr" => "\u{2190}",
                        "rarr" => "\u{2192}",
                        "uarr" => "\u{2191}",
                        "darr" => "\u{2193}",
                        "harr" => "\u{2194}",
                        "check" => "\u{2713}",
                        "cross" => "\u{2717}",
                        "star" => "\u{2605}",
                        _ => "",
                    }
                    .to_string(),
                )
                .filter(|v| !v.is_empty())
            };
        match decoded {
            Some(text) => {
                out.push_str(&text);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

const VOID_TAGS: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];
const RAW_TEXT_TAGS: [&str; 4] = ["script", "style", "title", "textarea"];

/// Opening `tag` implicitly closes an open element of these kinds.
fn implied_close(tag: &str) -> &'static [&'static str] {
    match tag {
        "p" | "div" | "section" | "article" | "main" | "header" | "footer" | "nav" | "aside"
        | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "ul" | "ol" | "table" | "blockquote"
        | "pre" | "form" | "hr" | "figure" => &["p"],
        "li" => &["li", "p"],
        "tr" => &["tr", "td", "th"],
        "td" | "th" => &["td", "th"],
        "dt" | "dd" => &["dt", "dd", "p"],
        "option" => &["option"],
        "body" => &["head"],
        _ => &[],
    }
}

/// Byte index of the `</tag` that closes a raw-text element
/// starting the search at `from`, ASCII case-insensitive.
/// Scans bytes directly: lowercasing the rest of the
/// document per raw-text element (the previous approach)
/// is quadratic on script-heavy pages.
fn find_raw_text_close(html: &str, from: usize, tag: &str) -> Option<usize> {
    let bytes = html.as_bytes();
    let tag = tag.as_bytes();
    let mut i = from;
    while i + 2 + tag.len() <= bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + 2 + tag.len()].eq_ignore_ascii_case(tag)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Element-count cap for one document (hostile-page bound):
/// a 2 MiB body of `<p>` repeats would otherwise build
/// ~700k elements for layout/paint/cascade to walk. Past
/// the cap, tags are dropped and text still flows into the
/// current parent (labeled subset limit).
pub const MAX_HTML_ELEMENTS: usize = 250_000;

/// Tokenize + build a DOM. Recovery: unmatched end tags are
/// ignored, an end tag closes everything opened inside it, EOF
/// closes the rest. Depth is capped so hostile markup cannot
/// blow the stack in later recursive walks.
pub fn parse_html(html: &str, source_url: &str) -> Document {
    const MAX_DEPTH: usize = 256;
    let bytes = html.as_bytes();
    let mut stack: Vec<Element> = vec![Element {
        tag: "#document".into(),
        attrs: Vec::new(),
        children: Vec::new(),
    }];
    let mut i = 0usize;
    let mut element_count = 0usize;
    let push_text = |stack: &mut Vec<Element>, raw: &str| {
        if raw.is_empty() {
            return;
        }
        let text = decode_entities(raw);
        if let Some(top) = stack.last_mut() {
            if let Some(Node::Text(prev)) = top.children.last_mut() {
                prev.push_str(&text);
            } else {
                top.children.push(Node::Text(text));
            }
        }
    };
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            push_text(&mut stack, &html[start..i]);
            continue;
        }
        // Comment / doctype / processing instruction.
        if html[i..].starts_with("<!--") {
            i = html[i..]
                .find("-->")
                .map(|p| i + p + 3)
                .unwrap_or(bytes.len());
            continue;
        }
        if html[i..].starts_with("<!") || html[i..].starts_with("<?") {
            i = html[i..]
                .find('>')
                .map(|p| i + p + 1)
                .unwrap_or(bytes.len());
            continue;
        }
        // A '<' not starting a tag name is literal text.
        let next = bytes.get(i + 1).copied().unwrap_or(b' ');
        if !(next.is_ascii_alphabetic() || next == b'/') {
            push_text(&mut stack, "<");
            i += 1;
            continue;
        }
        let Some(gt) = find_tag_end(html, i) else {
            push_text(&mut stack, &html[i..]);
            break;
        };
        let inside = &html[i + 1..gt];
        i = gt + 1;
        if let Some(end_name) = inside.strip_prefix('/') {
            let name = end_name
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            // Close up to and including the matching open element.
            if let Some(pos) = stack.iter().rposition(|el| el.tag == name) {
                if pos > 0 {
                    while stack.len() > pos {
                        let done = stack.pop().unwrap();
                        stack.last_mut().unwrap().children.push(Node::Element(done));
                    }
                }
            }
            continue;
        }
        let self_closing = inside.trim_end().ends_with('/');
        let inside = inside.trim_end().strip_suffix('/').unwrap_or(inside);
        let (tag, attrs) = parse_tag(inside);
        if tag.is_empty() {
            continue;
        }
        element_count += 1;
        if element_count > MAX_HTML_ELEMENTS {
            // Past the cap tags drop, but raw-text content
            // (script/style) must still be consumed as raw
            // text, not reparsed as page content.
            if RAW_TEXT_TAGS.contains(&tag.as_str()) && !self_closing {
                let end = find_raw_text_close(html, i, &tag).unwrap_or(bytes.len());
                i = if end < bytes.len() {
                    html[end..]
                        .find('>')
                        .map(|p| end + p + 1)
                        .unwrap_or(bytes.len())
                } else {
                    end
                };
            }
            continue;
        }
        for close in implied_close(&tag) {
            if stack.last().map(|el| el.tag.as_str()) == Some(close) {
                let done = stack.pop().unwrap();
                stack.last_mut().unwrap().children.push(Node::Element(done));
            }
        }
        let element = Element {
            tag: tag.clone(),
            attrs,
            children: Vec::new(),
        };
        if VOID_TAGS.contains(&tag.as_str()) || self_closing || stack.len() >= MAX_DEPTH {
            stack
                .last_mut()
                .unwrap()
                .children
                .push(Node::Element(element));
            continue;
        }
        if RAW_TEXT_TAGS.contains(&tag.as_str()) {
            let end = find_raw_text_close(html, i, &tag)
                .map(|at| at - i)
                .unwrap_or(bytes.len() - i);
            let raw = &html[i..i + end];
            let mut element = element;
            let text = if tag == "title" || tag == "textarea" {
                decode_entities(raw)
            } else {
                raw.to_string()
            };
            if !text.is_empty() {
                element.children.push(Node::Text(text));
            }
            stack
                .last_mut()
                .unwrap()
                .children
                .push(Node::Element(element));
            // Skip past the end tag.
            i += end;
            if i < bytes.len() {
                i = html[i..]
                    .find('>')
                    .map(|p| i + p + 1)
                    .unwrap_or(bytes.len());
            }
            continue;
        }
        stack.push(element);
    }
    while stack.len() > 1 {
        let done = stack.pop().unwrap();
        stack.last_mut().unwrap().children.push(Node::Element(done));
    }
    let mut root = stack.pop().unwrap();

    // <meta http-equiv="Content-Security-Policy"> policies.
    // (Header policies arrive later via apply_csp_headers;
    // both intersect.) Meta policy applies to the whole
    // document in this engine -- scripts/styles are not run
    // incrementally during parsing, so there is no
    // before-the-meta execution window to preserve.
    let mut csp = CspSet::default();
    collect_meta_csp(&root, &mut csp);
    // <meta name="referrer" content="...">: last recognized
    // policy in document order wins; a Referrer-Policy
    // response header overrides it later.
    let mut referrer_policy = ReferrerPolicy::default();
    collect_meta_referrer(&root, &mut referrer_policy);
    if !csp.is_empty() {
        strip_csp_forbidden_attrs(&mut root, &csp);
    }

    let title = root
        .find_first("title")
        .map(|t| collapse_ws(&t.text_content()))
        .unwrap_or_default();
    let base_url = root
        .find_first("base")
        .and_then(|b| b.attr("href"))
        .and_then(|href| resolve_url(source_url, href))
        .filter(|candidate| csp.allows_url(ResourceKind::BaseUri, source_url, candidate, None))
        .unwrap_or_else(|| source_url.to_string());
    let mut stylesheets = Vec::new();
    collect_styles_csp(&root, &csp, &mut stylesheets);
    let script_count = root.count_tag("script");
    let image_count = root.count_tag("img");
    let external_css = count_external_css(&root);
    let mut notes = Vec::new();
    if script_count > 0 {
        notes.push(format!(
            "{script_count} script(s) present: not run yet (the JS subset runs on load)"
        ));
    }
    if external_css > 0 {
        notes.push(format!(
            "{external_css} external stylesheet(s) not fetched yet"
        ));
    }
    if image_count > 0 {
        notes.push(format!(
            "{image_count} image(s) present: fetched and decoded on load (alt placeholder until then)"
        ));
    }
    let font_face_count: usize = stylesheets.iter().map(|sheet| sheet.font_faces.len()).sum();
    if font_face_count > 0 {
        notes.push(format!(
            "{font_face_count} @font-face webfont(s) declared: fetched on load (fallback font stack until then)"
        ));
    }
    if root.count_tag("form") > 0 {
        notes.push("form controls are interactive widgets; GET/POST forms submit".into());
    }
    Document {
        root,
        title,
        base_url,
        source_url: source_url.to_string(),
        stylesheets,
        notes,
        script_count,
        image_count,
        images: HashMap::new(),
        image_errors: HashMap::new(),
        webfonts: Vec::new(),
        webfont_errors: Vec::new(),
        media_env: MediaEnv::default(),
        csp,
        referrer_policy,
        referrer: String::new(),
        coop: Coop::default(),
        coep: Coep::default(),
        permissions_policy: PermissionsPolicy::default(),
        x_frame_options: None,
    }
}

/// Collect `<meta name="referrer">` policies in document
/// order (last recognized wins).
fn collect_meta_referrer(el: &Element, policy: &mut ReferrerPolicy) {
    if el.tag == "meta"
        && el
            .attr("name")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("referrer"))
    {
        if let Some(content) = el.attr("content") {
            if let Some(found) = ReferrerPolicy::parse_header(content) {
                *policy = found;
            }
        }
    }
    for child in &el.children {
        if let Node::Element(e) = child {
            collect_meta_referrer(e, policy);
        }
    }
}

/// Collect `<meta http-equiv="Content-Security-Policy">`
/// policies in document order (capped by [`CspSet`]).
fn collect_meta_csp(el: &Element, csp: &mut CspSet) {
    if el.tag == "meta"
        && el
            .attr("http-equiv")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("content-security-policy"))
    {
        if let Some(content) = el.attr("content") {
            csp.add_from_meta(content);
        }
    }
    for child in &el.children {
        if let Node::Element(e) = child {
            collect_meta_csp(e, csp);
        }
    }
}

/// Strip inline attributes CSP forbids: `on*` event handlers
/// (script-src-attr) and `style=` (style-src-attr), unless
/// the element carries a matching nonce or the content hash
/// matches (with 'unsafe-hashes'). Also strips
/// `javascript:` hrefs when inline script is forbidden --
/// clicking one is inline script execution.
/// Per-element referrer policy: `rel="noreferrer"` forces
/// `no-referrer` (it wins over `referrerpolicy`, per HTML),
/// otherwise a recognized `referrerpolicy` attribute value.
/// `None` inherits the document policy.
pub(crate) fn element_referrer_policy(el: &Element) -> Option<ReferrerPolicy> {
    if el.attr("rel").is_some_and(|rel| {
        rel.split_ascii_whitespace()
            .any(|t| t.eq_ignore_ascii_case("noreferrer"))
    }) {
        return Some(ReferrerPolicy::NoReferrer);
    }
    el.attr("referrerpolicy")
        .and_then(ReferrerPolicy::parse_token)
}

pub(crate) fn strip_csp_forbidden_attrs(el: &mut Element, csp: &CspSet) {
    let nonce = el.attr("nonce").map(|n| n.to_string());
    el.attrs.retain(|(name, value)| {
        let lower = name.to_ascii_lowercase();
        if lower.len() > 2 && lower.starts_with("on") {
            return csp.allows_inline(ResourceKind::ScriptAttr, nonce.as_deref(), value);
        }
        if lower == "style" {
            return csp.allows_inline(ResourceKind::StyleAttr, nonce.as_deref(), value);
        }
        if (lower == "href" || lower == "xlink:href")
            && value
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("javascript:")
        {
            return csp.allows_inline(ResourceKind::ScriptAttr, None, "");
        }
        true
    });
    for child in &mut el.children {
        if let Node::Element(e) = child {
            strip_csp_forbidden_attrs(e, csp);
        }
    }
}

pub(crate) fn collect_styles(el: &Element, out: &mut Vec<StyleSheet>) {
    collect_styles_csp(el, &CspSet::default(), out);
}

/// [`collect_styles`] under CSP: inline `<style>` blocks the
/// policy forbids (style-src-elem, nonce/hash honored) never
/// enter the cascade.
pub(crate) fn collect_styles_csp(el: &Element, csp: &CspSet, out: &mut Vec<StyleSheet>) {
    if el.tag == "style" {
        let css = el.text_content();
        if csp.allows_inline(ResourceKind::StyleElem, el.attr("nonce"), &css) {
            let mut sheet = parse_css(&css);
            if let Some(media) = el.attr("media") {
                sheet.apply_media(&parse_media_query_list(media));
            }
            out.push(sheet);
        }
    }
    for child in &el.children {
        if let Node::Element(e) = child {
            collect_styles_csp(e, csp, out);
        }
    }
}

/// Pick a `srcset` candidate: largest width descriptor when
/// present (layout clamps to the container), else the first
/// candidate. Density descriptors are accepted and ignored.
pub fn pick_srcset(srcset: &str) -> Option<String> {
    let mut best: Option<(f32, String)> = None;
    let mut first: Option<String> = None;
    for cand in srcset.split(',') {
        let mut parts = cand.split_whitespace();
        let Some(url) = parts.next() else { continue };
        if url.is_empty() {
            continue;
        }
        if first.is_none() {
            first = Some(url.to_string());
        }
        let mut width = 0.0f32;
        for desc in parts {
            if let Some(w) = desc.strip_suffix('w') {
                width = w.parse::<f32>().unwrap_or(0.0);
            }
        }
        if width > 0.0 && best.as_ref().map(|(bw, _)| width > *bw).unwrap_or(true) {
            best = Some((width, url.to_string()));
        }
    }
    best.map(|(_, u)| u).or(first)
}

/// Resolved URL an `<img>` will load: `srcset` wins over `src`
/// (per spec when both present and srcset is valid).
pub fn image_url_for(el: &Element, base: &str) -> Option<String> {
    let raw = el
        .attr("srcset")
        .and_then(pick_srcset)
        .or_else(|| el.attr("src").map(|s| s.to_string()))?;
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with("javascript:") {
        return None;
    }
    // data: image URLs are allowed for images (not navigation).
    if raw.to_ascii_lowercase().starts_with("data:image/") {
        return Some(raw.to_string());
    }
    resolve_url(base, raw)
}

fn collect_image_urls(el: &Element, base: &str, out: &mut Vec<(String, Option<ReferrerPolicy>)>) {
    if el.tag == "img" {
        if let Some(url) = image_url_for(el, base) {
            out.push((url, element_referrer_policy(el)));
        }
    }
    if el.tag == "picture" {
        // First <source srcset> wins; the nested <img> is the
        // fallback and is visited as a child anyway.
        for child in &el.children {
            if let Node::Element(src) = child {
                if src.tag == "source" {
                    if let Some(url) = src
                        .attr("srcset")
                        .and_then(pick_srcset)
                        .and_then(|u| resolve_url(base, &u))
                    {
                        out.push((url, element_referrer_policy(src)));
                        break;
                    }
                }
            }
        }
    }
    if el.tag == "input"
        && el
            .attr("type")
            .map(|t| t.eq_ignore_ascii_case("image"))
            .unwrap_or(false)
    {
        if let Some(url) = image_url_for(el, base) {
            out.push((url, element_referrer_policy(el)));
        }
    }
    for child in &el.children {
        if let Node::Element(e) = child {
            collect_image_urls(e, base, out);
        }
    }
}

fn count_external_css(el: &Element) -> usize {
    let mut n = usize::from(
        el.tag == "link"
            && el
                .attr("rel")
                .map(|r| r.to_ascii_lowercase().contains("stylesheet"))
                .unwrap_or(false),
    );
    for child in &el.children {
        if let Node::Element(e) = child {
            n += count_external_css(e);
        }
    }
    n
}

/// Index of the '>' ending the tag at `start`, skipping quoted
/// attribute values.
fn find_tag_end(html: &str, start: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = start + 1;
    while i < bytes.len() {
        match (quote, bytes[i]) {
            (Some(q), b) if b == q => quote = None,
            (None, b'"' | b'\'') => quote = Some(bytes[i]),
            (None, b'>') => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_tag(inside: &str) -> (String, Vec<(String, String)>) {
    let bytes = inside.as_bytes();
    let mut i = 0;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let tag = inside[..i].to_ascii_lowercase();
    let mut attrs: Vec<(String, String)> = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let name = inside[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let value_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = inside[value_start..i].to_string();
                i = (i + 1).min(bytes.len());
            } else {
                let value_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = inside[value_start..i].to_string();
            }
        }
        if !name.is_empty() && !attrs.iter().any(|(k, _)| *k == name) {
            attrs.push((name, decode_entities(&value)));
        }
    }
    (tag, attrs)
}

// ------------------------------------------------------------------ CSS

/// Combinator joining `parts[i]` to `parts[i + 1]` in a selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Combinator {
    Descendant,
    Child,
    AdjacentSibling,
    GeneralSibling,
    /// Column combinator (`||`, Selectors 4): parses as a valid
    /// selector, but this engine has no table-column context,
    /// so it never matches (honest under-match, never a guess).
    Column,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Selector {
    /// Compound selectors, outermost first.
    pub parts: Vec<SimpleSelector>,
    /// `combinators[i]` joins `parts[i]` to `parts[i + 1]`;
    /// empty for a single compound.
    pub combinators: Vec<Combinator>,
    pub specificity: (u32, u32, u32),
}

impl Selector {
    /// `::before`/`::after` on the last compound, if any.
    pub fn pseudo_element(&self) -> Option<PseudoClass> {
        self.parts.last().and_then(|last| {
            last.pseudos.iter().find_map(|p| match p {
                PseudoClass::Before => Some(PseudoClass::Before),
                PseudoClass::After => Some(PseudoClass::After),
                _ => None,
            })
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SimpleSelector {
    pub tag: Option<String>,
    pub classes: Vec<String>,
    /// Every `#id` in the compound: `#a#a` matches `id=a` with
    /// doubled specificity, `#a#b` matches nothing.
    pub ids: Vec<String>,
    pub attrs: Vec<AttrSelector>,
    pub pseudos: Vec<PseudoClass>,
    /// A pseudo-element (`::before`, `::selection`, legacy
    /// `:after`, ...) was present; valid only as the final
    /// component of the final compound.
    pub has_pseudo_element: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttrOp {
    Exists,
    Equals,
    Includes,  // ~=
    DashMatch, // |=
    Prefix,    // ^=
    Suffix,    // $=
    Substring, // *=
}

#[derive(Clone, Debug, PartialEq)]
pub struct AttrSelector {
    pub name: String,
    pub op: AttrOp,
    pub value: String,
    pub insensitive: bool,
}

/// Structural / state pseudo-classes this engine can evaluate
/// statically. Dynamic ones (`:hover`, `:focus`, ...) parse as
/// [`PseudoClass::Never`] so `a:hover` simply does not apply to a
/// static render while `:not(:hover)` still works; unknown
/// pseudo-classes drop the whole selector (honest, no guessing).
#[derive(Clone, Debug, PartialEq)]
pub enum PseudoClass {
    Root,
    Empty,
    FirstChild,
    LastChild,
    OnlyChild,
    FirstOfType,
    LastOfType,
    OnlyOfType,
    /// `an + b` against the 1-based index among element
    /// siblings, optionally filtered by an `of <selector-list>`
    /// argument (Selectors 4; only the child variants take one).
    NthChild(i32, i32, Option<Vec<Selector>>),
    NthLastChild(i32, i32, Option<Vec<Selector>>),
    NthOfType(i32, i32),
    NthLastOfType(i32, i32),
    Checked,
    Disabled,
    Enabled,
    Required,
    Optional,
    ReadOnly,
    ReadWrite,
    Link,
    Scope,
    /// `:lang(<language-range-list>)`, ASCII case-insensitive,
    /// inherited through ancestors.
    Lang(Vec<String>),
    /// `:dir(ltr|rtl)`; `true` is rtl.
    Dir(bool),
    Defined,
    Open,
    PlaceholderShown,
    DefaultChecked,
    Not(Vec<Selector>),
    Is(Vec<Selector>),
    Where(Vec<Selector>),
    /// `:has(<relative-selector-list>)` (Selectors 4): matches
    /// when any relative selector, anchored at this element,
    /// matches some element. Nested `:has` and pseudo-elements
    /// inside the argument are invalid and drop the selector;
    /// `:scope` inside is not modeled and also drops it.
    Has(Vec<RelativeSelector>),
    /// `::before` generated content (last compound only).
    Before,
    /// `::after` generated content (last compound only).
    After,
    Never,
}

/// One `:has()` argument: a complex selector plus the combinator
/// anchoring its first compound to the `:has` element itself
/// (descendant when no combinator is written).
#[derive(Clone, Debug, PartialEq)]
pub struct RelativeSelector {
    pub combinator: Combinator,
    pub selector: Selector,
}

fn nth_matches(a: i32, b: i32, pos: i32) -> bool {
    let (a, b, pos) = (a as i64, b as i64, pos as i64);
    if a == 0 {
        return pos == b;
    }
    let diff = pos - b;
    diff % a == 0 && diff / a >= 0
}

/// Input types that can be `:read-write` / `:required` etc.
/// (a missing or unknown `type` behaves as `text` in HTML).
fn input_type(el: &Element) -> String {
    el.attr("type")
        .unwrap_or("text")
        .trim()
        .to_ascii_lowercase()
}

fn is_form_control(el: &Element) -> bool {
    matches!(
        el.tag.as_str(),
        "button" | "input" | "select" | "textarea" | "optgroup" | "option" | "fieldset"
    )
}

/// HTML "disabled" concept for selector matching: own
/// `disabled`, a disabled `optgroup` ancestor for `option`, and
/// a disabled `fieldset` ancestor for form controls other than
/// descendants of that fieldset's first `legend` child.
fn element_disabled(path: &[&Element]) -> bool {
    let el = path[path.len() - 1];
    if !is_form_control(el) {
        return false;
    }
    if el.attr("disabled").is_some() {
        return true;
    }
    if el.tag == "option"
        && path[..path.len() - 1]
            .iter()
            .any(|a| a.tag == "optgroup" && a.attr("disabled").is_some())
    {
        return true;
    }
    if matches!(el.tag.as_str(), "button" | "input" | "select" | "textarea") {
        for (i, ancestor) in path[..path.len() - 1].iter().enumerate() {
            if ancestor.tag == "fieldset" && ancestor.attr("disabled").is_some() {
                // Exception: descendants of the first legend
                // element child of the fieldset stay enabled.
                let first_legend = ancestor.children.iter().find_map(|n| match n {
                    Node::Element(e) if e.tag == "legend" => Some(e),
                    _ => None,
                });
                let in_first_legend = first_legend
                    .is_some_and(|legend| path[i + 1..].iter().any(|e| std::ptr::eq(*e, legend)));
                if !in_first_legend {
                    return true;
                }
            }
        }
    }
    false
}

fn element_read_write(path: &[&Element]) -> bool {
    let el = path[path.len() - 1];
    // contenteditable: nearest ancestor-or-self that declares
    // it decides; editable descendants are :read-write too.
    for ancestor in path.iter().rev() {
        if let Some(value) = ancestor.attr("contenteditable") {
            let value = value.trim().to_ascii_lowercase();
            if matches!(value.as_str(), "" | "true" | "plaintext-only") {
                return true;
            }
            if value == "false" {
                break;
            }
        }
    }
    if el.attr("readonly").is_some() || element_disabled(path) {
        return false;
    }
    match el.tag.as_str() {
        "textarea" => true,
        "input" => matches!(
            input_type(el).as_str(),
            "text"
                | "search"
                | "url"
                | "tel"
                | "email"
                | "password"
                | "date"
                | "month"
                | "week"
                | "time"
                | "datetime-local"
                | "number"
        ),
        _ => false,
    }
}

/// Effective directionality for `:dir()`: nearest `dir`
/// ancestor-or-self (`auto` resolves from the first strong
/// character of the text, a labeled approximation), else ltr.
fn element_is_rtl(path: &[&Element]) -> bool {
    for ancestor in path.iter().rev() {
        if let Some(dir) = ancestor.attr("dir") {
            match dir.trim().to_ascii_lowercase().as_str() {
                "rtl" => return true,
                "ltr" => return false,
                "auto" => {
                    for ch in ancestor.text_content().chars() {
                        if ('\u{0590}'..='\u{08ff}').contains(&ch)
                            || ('\u{fb1d}'..='\u{fdff}').contains(&ch)
                            || ('\u{fe70}'..='\u{feff}').contains(&ch)
                        {
                            return true;
                        }
                        if ch.is_alphabetic() {
                            return false;
                        }
                    }
                    return false;
                }
                _ => {}
            }
        }
    }
    false
}

/// Sibling context for one element in an ancestor path, derived
/// from the parent element's children (the path alone is enough:
/// `path[len - 2]` is the parent).
struct SiblingCtx<'a> {
    siblings: Vec<&'a Element>,
    index: usize, // 0-based among element siblings
}

fn sibling_ctx<'a>(path: &[&'a Element]) -> SiblingCtx<'a> {
    let el = path[path.len() - 1];
    if path.len() < 2 {
        return SiblingCtx {
            siblings: vec![el],
            index: 0,
        };
    }
    let parent = path[path.len() - 2];
    let siblings: Vec<&Element> = parent
        .children
        .iter()
        .filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
        .collect();
    let index = siblings
        .iter()
        .position(|e| std::ptr::eq(*e, el))
        .unwrap_or(0);
    if siblings.is_empty() {
        return SiblingCtx {
            siblings: vec![el],
            index: 0,
        };
    }
    SiblingCtx { siblings, index }
}

/// `:nth-child(an+b of S)`: position among siblings matching
/// `S` (the element itself must match `S`); without `of`, the
/// plain sibling position. `from_end` is the `nth-last` form.
fn nth_filtered(
    a: i32,
    b: i32,
    of: &Option<Vec<Selector>>,
    path: &[&Element],
    ctx: &SiblingCtx,
    from_end: bool,
    scope_index: usize,
) -> bool {
    let Some(selectors) = of else {
        let pos = ctx.index as i32 + 1;
        let count = ctx.siblings.len() as i32;
        return nth_matches(a, b, if from_end { count - pos + 1 } else { pos });
    };
    let el = path[path.len() - 1];
    let mut filtered_pos: Option<i32> = None;
    let mut filtered_count = 0i32;
    for sibling in &ctx.siblings {
        let mut sibling_path: Vec<&Element> = path[..path.len() - 1].to_vec();
        sibling_path.push(sibling);
        if selectors
            .iter()
            .any(|s| s.matches_scoped(&sibling_path, scope_index))
        {
            filtered_count += 1;
            if std::ptr::eq(*sibling, el) {
                filtered_pos = Some(filtered_count);
            }
        }
    }
    match filtered_pos {
        Some(pos) => nth_matches(
            a,
            b,
            if from_end {
                filtered_count - pos + 1
            } else {
                pos
            },
        ),
        None => false,
    }
}

impl SimpleSelector {
    #[allow(dead_code)]
    pub(crate) fn matches(&self, el: &Element) -> bool {
        // Context-free check (tag/class/id/attr + state pseudos);
        // structural pseudos need the path and are checked in
        // `matches_in_path`. Kept for simple callers/tests.
        self.matches_basic(el)
            && self
                .pseudos
                .iter()
                .all(|p| !matches!(p, PseudoClass::Never))
    }

    fn matches_basic(&self, el: &Element) -> bool {
        if let Some(tag) = &self.tag {
            if tag != "*" && *tag != el.tag {
                return false;
            }
        }
        if !self.ids.iter().all(|id| el.attr("id") == Some(id.as_str())) {
            return false;
        }
        if !self.classes.iter().all(|c| el.has_class(c)) {
            return false;
        }
        self.attrs.iter().all(|a| a.matches(el))
    }

    fn matches_in_path(&self, path: &[&Element], scope_index: usize) -> bool {
        let el = path[path.len() - 1];
        if !self.matches_basic(el) {
            return false;
        }
        if self.pseudos.is_empty() {
            return true;
        }
        let ctx = sibling_ctx(path);
        let pos = ctx.index as i32 + 1;
        let count = ctx.siblings.len() as i32;
        let type_pos = ctx.siblings[..=ctx.index]
            .iter()
            .filter(|e| e.tag == el.tag)
            .count() as i32;
        let type_count = ctx.siblings.iter().filter(|e| e.tag == el.tag).count() as i32;
        self.pseudos.iter().all(|pseudo| match pseudo {
            PseudoClass::Never => false,
            // Pseudo-element rules match the originating
            // element; computed_style routes them to the
            // generated box instead of the element itself.
            PseudoClass::Before | PseudoClass::After => true,
            PseudoClass::Root => path.len() - 1 == root_index(path),
            // In a document stylesheet the scoping root is the
            // root element (index 0); a scoped querySelector
            // passes its scope element's index in the chain.
            PseudoClass::Scope => path.len() - 1 == scope_index,
            // Whitespace text is content: only a truly childless
            // element (or empty text nodes) is :empty.
            PseudoClass::Empty => el.children.iter().all(|n| match n {
                Node::Element(_) => false,
                Node::Text(t) => t.is_empty(),
            }),
            PseudoClass::FirstChild => pos == 1,
            PseudoClass::LastChild => pos == count,
            PseudoClass::OnlyChild => count == 1,
            PseudoClass::FirstOfType => type_pos == 1,
            PseudoClass::LastOfType => type_pos == type_count,
            PseudoClass::OnlyOfType => type_count == 1,
            PseudoClass::NthChild(a, b, of) => {
                nth_filtered(*a, *b, of, path, &ctx, false, scope_index)
            }
            PseudoClass::NthLastChild(a, b, of) => {
                nth_filtered(*a, *b, of, path, &ctx, true, scope_index)
            }
            PseudoClass::NthOfType(a, b) => nth_matches(*a, *b, type_pos),
            PseudoClass::NthLastOfType(a, b) => nth_matches(*a, *b, type_count - type_pos + 1),
            PseudoClass::Checked => {
                (el.tag == "input" && el.attr("checked").is_some())
                    || (el.tag == "option" && el.attr("selected").is_some())
            }
            PseudoClass::DefaultChecked => {
                (el.tag == "input"
                    && matches!(input_type(el).as_str(), "checkbox" | "radio")
                    && el.attr("checked").is_some())
                    || (el.tag == "option" && el.attr("selected").is_some())
            }
            PseudoClass::Disabled => element_disabled(path),
            PseudoClass::Enabled => {
                is_form_control(el)
                    && !(el.tag == "input" && input_type(el) == "hidden")
                    && !element_disabled(path)
            }
            PseudoClass::Required => {
                (matches!(el.tag.as_str(), "select" | "textarea")
                    || (el.tag == "input" && input_type(el) != "hidden"))
                    && el.attr("required").is_some()
            }
            PseudoClass::Optional => {
                (matches!(el.tag.as_str(), "select" | "textarea")
                    || (el.tag == "input" && input_type(el) != "hidden"))
                    && el.attr("required").is_none()
            }
            PseudoClass::ReadWrite => element_read_write(path),
            PseudoClass::ReadOnly => !element_read_write(path),
            PseudoClass::Link => {
                matches!(el.tag.as_str(), "a" | "area" | "link") && el.attr("href").is_some()
            }
            PseudoClass::Lang(ranges) => {
                let lang = path.iter().rev().find_map(|ancestor| {
                    ancestor
                        .attr("lang")
                        .or_else(|| ancestor.attr("xml:lang"))
                        .map(|v| v.trim().to_ascii_lowercase())
                        .filter(|v| !v.is_empty())
                });
                match lang {
                    Some(lang) => ranges.iter().any(|range| {
                        range == "*"
                            || lang == *range
                            || lang
                                .strip_prefix(range.as_str())
                                .is_some_and(|rest| rest.starts_with('-'))
                    }),
                    None => false,
                }
            }
            PseudoClass::Dir(rtl) => element_is_rtl(path) == *rtl,
            // Built-in elements are defined; hyphenated custom
            // elements have no registry in this engine.
            PseudoClass::Defined => !el.tag.contains('-'),
            PseudoClass::Open => {
                matches!(el.tag.as_str(), "details" | "dialog") && el.attr("open").is_some()
            }
            PseudoClass::PlaceholderShown => {
                matches!(el.tag.as_str(), "input" | "textarea")
                    && el.attr("placeholder").is_some_and(|v| !v.is_empty())
                    && match el.tag.as_str() {
                        "input" => el.attr("value").is_none_or(|v| v.is_empty()),
                        _ => el.text_content().is_empty(),
                    }
            }
            PseudoClass::Not(inner) => !inner.iter().any(|s| s.matches_scoped(path, scope_index)),
            PseudoClass::Is(inner) | PseudoClass::Where(inner) => {
                inner.iter().any(|s| s.matches_scoped(path, scope_index))
            }
            PseudoClass::Has(inner) => inner
                .iter()
                .any(|rel| rel.matches_from_scope(path, scope_index)),
        })
    }
}

impl AttrSelector {
    fn matches(&self, el: &Element) -> bool {
        let Some(actual) = el.attr(&self.name) else {
            return false;
        };
        if self.op == AttrOp::Exists {
            return true;
        }
        // HTML defines a list of attributes whose values match
        // ASCII case-insensitively in selectors even without
        // the `i` flag (type, rel, lang, ...).
        const HTML_CASE_INSENSITIVE_ATTRS: &[&str] = &[
            "accept",
            "accept-charset",
            "align",
            "alink",
            "axis",
            "bgcolor",
            "charset",
            "checked",
            "clear",
            "codetype",
            "color",
            "compact",
            "declare",
            "defer",
            "dir",
            "direction",
            "disabled",
            "enctype",
            "face",
            "frame",
            "hreflang",
            "http-equiv",
            "lang",
            "language",
            "link",
            "media",
            "method",
            "multiple",
            "nohref",
            "noresize",
            "noshade",
            "nowrap",
            "readonly",
            "rel",
            "rev",
            "rules",
            "scope",
            "scrolling",
            "selected",
            "shape",
            "target",
            "text",
            "type",
            "valign",
            "valuetype",
            "vlink",
        ];
        let insensitive =
            self.insensitive || HTML_CASE_INSENSITIVE_ATTRS.contains(&self.name.as_str());
        let (actual, value) = if insensitive {
            (actual.to_ascii_lowercase(), self.value.to_ascii_lowercase())
        } else {
            (actual.to_string(), self.value.clone())
        };
        match self.op {
            AttrOp::Exists => true,
            AttrOp::Equals => actual == value,
            AttrOp::Includes => !value.is_empty() && actual.split_whitespace().any(|w| w == value),
            AttrOp::DashMatch => actual == value || actual.starts_with(&format!("{value}-")),
            AttrOp::Prefix => !value.is_empty() && actual.starts_with(&value),
            AttrOp::Suffix => !value.is_empty() && actual.ends_with(&value),
            AttrOp::Substring => !value.is_empty() && actual.contains(&value),
        }
    }
}

/// Index of the root element in an ancestor chain: the DOM
/// root is a `#document` wrapper, so the root element (`:root`,
/// document `:scope`) is its first element child.
fn root_index(path: &[&Element]) -> usize {
    if path.first().is_some_and(|el| el.tag == "#document") && path.len() > 1 {
        1
    } else {
        0
    }
}

impl Selector {
    pub(crate) fn matches(&self, path: &[&Element]) -> bool {
        // Document stylesheet: the scoping root is the root
        // element (past the #document wrapper, when present).
        self.matches_scoped(path, root_index(path))
    }

    /// Match with `:scope` bound to `path[scope_index]`.
    pub(crate) fn matches_scoped(&self, path: &[&Element], scope_index: usize) -> bool {
        if path.is_empty() || self.parts.is_empty() {
            return false;
        }
        self.matches_from(self.parts.len() - 1, path, None, scope_index)
    }

    /// `anchor` is set only for `:has()` relative selectors: when
    /// the walk reaches the first compound, the element it matched
    /// (the tail of `path` at that point, whose prefix is its true
    /// ancestor chain) must bear the anchor combinator's relation
    /// to the `:has` element. This is what stops
    /// `div:has(div span)` from matching via the scope `div`
    /// itself: the first compound must match a *descendant* div.
    fn matches_from(
        &self,
        part: usize,
        path: &[&Element],
        anchor: Option<(&[&Element], Combinator)>,
        scope_index: usize,
    ) -> bool {
        if !self.parts[part].matches_in_path(path, scope_index) {
            return false;
        }
        if part == 0 {
            return match anchor {
                None => true,
                Some((scope, combinator)) => anchored_to(path, scope, combinator),
            };
        }
        let combinator = self
            .combinators
            .get(part - 1)
            .copied()
            .unwrap_or(Combinator::Descendant);
        match combinator {
            Combinator::Child => {
                path.len() >= 2
                    && self.matches_from(part - 1, &path[..path.len() - 1], anchor, scope_index)
            }
            Combinator::Descendant => (1..path.len())
                .rev()
                .any(|end| self.matches_from(part - 1, &path[..end], anchor, scope_index)),
            Combinator::Column => false,
            Combinator::AdjacentSibling | Combinator::GeneralSibling => {
                let ctx = sibling_ctx(path);
                if ctx.index == 0 {
                    return false;
                }
                let candidates: Vec<usize> = if combinator == Combinator::AdjacentSibling {
                    vec![ctx.index - 1]
                } else {
                    (0..ctx.index).rev().collect()
                };
                candidates.into_iter().any(|i| {
                    let mut sibling_path: Vec<&Element> = path[..path.len() - 1].to_vec();
                    sibling_path.push(ctx.siblings[i]);
                    self.matches_from(part - 1, &sibling_path, anchor, scope_index)
                })
            }
        }
    }
}

/// Does the element at the tail of `path` stand in `combinator`
/// relation to the element at the tail of `scope`? Both paths are
/// true ancestor chains (root first), so identity is pointer
/// equality on the shared prefix.
fn anchored_to(path: &[&Element], scope: &[&Element], combinator: Combinator) -> bool {
    let same_prefix = |a: &[&Element], b: &[&Element]| {
        a.len() == b.len() && a.iter().zip(b).all(|(x, y)| std::ptr::eq(*x, *y))
    };
    match combinator {
        Combinator::Column => false,
        // Strict descendant: scope is a proper prefix of path.
        Combinator::Descendant => {
            path.len() > scope.len() && same_prefix(&path[..scope.len()], scope)
        }
        Combinator::Child => {
            path.len() == scope.len() + 1 && same_prefix(&path[..scope.len()], scope)
        }
        Combinator::AdjacentSibling | Combinator::GeneralSibling => {
            if scope.len() < 2 || path.len() != scope.len() {
                return false;
            }
            if !same_prefix(&path[..path.len() - 1], &scope[..scope.len() - 1]) {
                return false;
            }
            let ctx = sibling_ctx(scope);
            let Some(index) = ctx
                .siblings
                .iter()
                .position(|e| std::ptr::eq(*e, path[path.len() - 1]))
            else {
                return false;
            };
            if combinator == Combinator::AdjacentSibling {
                index == ctx.index + 1
            } else {
                index > ctx.index
            }
        }
    }
}

/// Candidate cap for one `:has()` evaluation, so a pathological
/// page cannot make style matching unbounded. Past the cap the
/// search stops and may under-match (never over-match).
const MAX_HAS_CANDIDATES: usize = 20_000;

impl RelativeSelector {
    fn matches_from_scope(&self, scope: &[&Element], scope_index: usize) -> bool {
        // Candidate targets: for descendant/child anchors the
        // matched element always lies in the scope subtree (later
        // sibling combinators stay inside it); for sibling anchors
        // it lies in a following sibling's subtree. The anchored
        // walk then verifies the first compound's exact relation.
        let mut stack: Vec<Vec<&Element>> = Vec::new();
        match self.combinator {
            Combinator::Descendant | Combinator::Child => {
                push_element_children(scope, &mut stack);
            }
            Combinator::Column => return false,
            Combinator::AdjacentSibling | Combinator::GeneralSibling => {
                if scope.len() < 2 {
                    return false;
                }
                // Seed every following sibling: the first compound
                // is one of them (the very next for `+`), and later
                // combinators (`+ a ~ b`) can reach further ones.
                let ctx = sibling_ctx(scope);
                for sibling in &ctx.siblings[(ctx.index + 1).min(ctx.siblings.len())..] {
                    let mut path: Vec<&Element> = scope[..scope.len() - 1].to_vec();
                    path.push(sibling);
                    stack.push(path);
                }
            }
        }
        let mut visited = 0usize;
        while let Some(path) = stack.pop() {
            visited += 1;
            if visited > MAX_HAS_CANDIDATES {
                return false;
            }
            let selector = &self.selector;
            if selector.matches_from(
                selector.parts.len() - 1,
                &path,
                Some((scope, self.combinator)),
                scope_index,
            ) {
                return true;
            }
            push_element_children(&path, &mut stack);
        }
        false
    }
}

fn push_element_children<'a>(path: &[&'a Element], stack: &mut Vec<Vec<&'a Element>>) {
    let el = path[path.len() - 1];
    for child in el.children.iter().rev() {
        if let Node::Element(child_el) = child {
            let mut child_path = path.to_vec();
            child_path.push(child_el);
            stack.push(child_path);
        }
    }
}

/// Environment `@media` queries evaluate against. The shell sets
/// this from the real canvas size and theme before layout; the
/// default is a desktop-light viewport for headless callers.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MediaEnv {
    pub width: f32,
    pub height: f32,
    pub dark: bool,
    pub reduced_motion: bool,
    /// Device pixels per CSS pixel (`resolution` feature and
    /// JS `devicePixelRatio`). The shell sets this from the
    /// page zoom; 1.0 until it does.
    pub resolution_dppx: f32,
}

impl Default for MediaEnv {
    fn default() -> Self {
        MediaEnv {
            width: 1280.0,
            height: 800.0,
            dark: false,
            reduced_motion: false,
            resolution_dppx: 1.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MediaQuery {
    pub negate: bool,
    pub media_type: Option<String>,
    /// `(feature, value)` pairs; value empty for boolean
    /// features. Two internal encodings from the Media Queries
    /// 4 condition parser: a `!` name prefix is a negated leaf
    /// (`not (hover: none)`), and a comparison suffix on a
    /// range feature (`width>`, `aspect-ratio<=`) is a range
    /// leaf with exact strict/inclusive semantics.
    pub features: Vec<(String, String)>,
}

/// Comma-separated media query list: matches when any query does.
#[derive(Clone, Debug, PartialEq)]
pub struct MediaQueryList(pub Vec<MediaQuery>);

/// One CSS length in a media feature, in CSS px. Supports the
/// absolute units (in/cm/mm/q/pt/pc anchored at 96px per inch),
/// font-relative em/rem against the 16px initial font size
/// (media queries never see the root element's font size),
/// viewport units vw/vh/vmin/vmax plus their sv*/lv*/dv*
/// spellings (this shell has no collapsing browser chrome, so
/// small/large/dynamic viewports coincide), and
/// `calc()`/`min()`/`max()`/`clamp()` arithmetic over those.
/// `ch`/`ex` need initial-font metrics we do not model, and
/// percentages have no reference length in a media query:
/// both are invalid here (the feature does not match), never
/// approximated. A unitless value is only valid as zero.
fn media_length_px(value: &str, env: &MediaEnv) -> Option<f32> {
    let v = value.trim().to_ascii_lowercase();
    let mut parser = MediaCalc {
        chars: v.chars().peekable(),
        env,
        depth: 0,
    };
    let (amount, is_length) = parser.parse_sum()?;
    parser.skip_ws();
    if parser.chars.peek().is_some() {
        return None;
    }
    if is_length || amount == 0.0 {
        amount.is_finite().then_some(amount)
    } else {
        None
    }
}

/// Bounded `calc()` evaluator for media lengths: `+ - * /`,
/// parentheses, nested calc/min/max/clamp, lengths and plain
/// numbers with CSS type rules (adding a length to a number,
/// multiplying two lengths, or dividing by a length or zero
/// is invalid).
struct MediaCalc<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    env: &'a MediaEnv,
    /// Factor nesting (parens, unary signs, calc/min/max/
    /// clamp calls), capped like the main calc parser so a
    /// hostile media query cannot overflow the stack.
    depth: usize,
}

impl MediaCalc<'_> {
    fn skip_ws(&mut self) {
        while self.chars.peek().is_some_and(|c| c.is_whitespace()) {
            self.chars.next();
        }
    }

    fn eat(&mut self, want: char) -> bool {
        self.skip_ws();
        if self.chars.peek() == Some(&want) {
            self.chars.next();
            true
        } else {
            false
        }
    }

    fn parse_sum(&mut self) -> Option<(f32, bool)> {
        let (mut amount, is_length) = self.parse_term()?;
        loop {
            self.skip_ws();
            let sign = match self.chars.peek() {
                Some('+') => 1.0,
                Some('-') => -1.0,
                _ => break,
            };
            self.chars.next();
            let (rhs, rhs_length) = self.parse_term()?;
            if rhs_length != is_length {
                return None;
            }
            amount += sign * rhs;
        }
        Some((amount, is_length))
    }

    fn parse_term(&mut self) -> Option<(f32, bool)> {
        let (mut amount, mut is_length) = self.parse_factor()?;
        loop {
            self.skip_ws();
            match self.chars.peek() {
                Some('*') => {
                    self.chars.next();
                    let (rhs, rhs_length) = self.parse_factor()?;
                    if is_length && rhs_length {
                        return None;
                    }
                    amount *= rhs;
                    is_length |= rhs_length;
                }
                Some('/') => {
                    self.chars.next();
                    let (rhs, rhs_length) = self.parse_factor()?;
                    if rhs_length || rhs == 0.0 {
                        return None;
                    }
                    amount /= rhs;
                }
                _ => break,
            }
        }
        Some((amount, is_length))
    }

    fn parse_factor(&mut self) -> Option<(f32, bool)> {
        self.depth += 1;
        if self.depth > 32 {
            self.depth -= 1;
            return None;
        }
        let value = self.parse_factor_inner();
        self.depth -= 1;
        value
    }

    fn parse_factor_inner(&mut self) -> Option<(f32, bool)> {
        self.skip_ws();
        match self.chars.peek()? {
            '(' => {
                self.chars.next();
                let value = self.parse_sum()?;
                self.eat(')').then_some(value)
            }
            '-' => {
                self.chars.next();
                let (amount, is_length) = self.parse_factor()?;
                Some((-amount, is_length))
            }
            '+' => {
                self.chars.next();
                self.parse_factor()
            }
            c if c.is_ascii_alphabetic() => {
                let mut name = String::new();
                while self
                    .chars
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '-')
                {
                    name.push(self.chars.next()?);
                }
                if !self.eat('(') {
                    return None;
                }
                let mut args = vec![self.parse_sum()?];
                while self.eat(',') {
                    args.push(self.parse_sum()?);
                }
                if !self.eat(')') {
                    return None;
                }
                let is_length = args[0].1;
                if args.iter().any(|a| a.1 != is_length) {
                    return None;
                }
                let amount = match name.as_str() {
                    "calc" if args.len() == 1 => args[0].0,
                    "min" => args.iter().map(|a| a.0).fold(f32::INFINITY, f32::min),
                    "max" => args.iter().map(|a| a.0).fold(f32::NEG_INFINITY, f32::max),
                    "clamp" if args.len() == 3 => {
                        // clamp(MIN, VAL, MAX) = max(MIN, min(VAL, MAX)).
                        args[0].0.max(args[1].0.min(args[2].0))
                    }
                    _ => return None,
                };
                Some((amount, is_length))
            }
            _ => {
                let mut number = String::new();
                let mut seen_digit = false;
                while let Some(c) = self.chars.peek() {
                    if c.is_ascii_digit() || *c == '.' {
                        seen_digit |= c.is_ascii_digit();
                        number.push(*c);
                        self.chars.next();
                    } else if (*c == 'e' || *c == 'E')
                        && number.chars().last().is_some_and(|p| p.is_ascii_digit())
                    {
                        // Exponent, only when digits follow the
                        // optional sign (so `1em` stays a unit).
                        let mut lookahead = self.chars.clone();
                        lookahead.next();
                        if matches!(lookahead.peek(), Some('+' | '-')) {
                            lookahead.next();
                        }
                        if lookahead.peek().is_some_and(|c| c.is_ascii_digit()) {
                            number.push(self.chars.next()?);
                            if matches!(self.chars.peek(), Some('+' | '-')) {
                                number.push(self.chars.next()?);
                            }
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if !seen_digit {
                    return None;
                }
                let amount: f32 = number.parse().ok()?;
                let mut unit = String::new();
                while self
                    .chars
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == '%')
                {
                    unit.push(self.chars.next()?);
                }
                if unit.is_empty() {
                    return Some((amount, false));
                }
                let scale = media_unit_scale(&unit, self.env)?;
                Some((amount * scale, true))
            }
        }
    }
}

/// CSS px per unit for the units `media_length_px` accepts.
fn media_unit_scale(unit: &str, env: &MediaEnv) -> Option<f32> {
    let (w, h) = (env.width, env.height);
    Some(match unit {
        "px" => 1.0,
        "em" | "rem" => 16.0,
        "in" => 96.0,
        "cm" => 96.0 / 2.54,
        "mm" => 96.0 / 25.4,
        "q" => 96.0 / 101.6,
        "pt" => 96.0 / 72.0,
        "pc" => 16.0,
        "vw" | "svw" | "lvw" | "dvw" => w / 100.0,
        "vh" | "svh" | "lvh" | "dvh" => h / 100.0,
        "vmin" | "svmin" | "lvmin" | "dvmin" => w.min(h) / 100.0,
        "vmax" | "svmax" | "lvmax" | "dvmax" => w.max(h) / 100.0,
        _ => return None,
    })
}

/// `resolution` value in dppx: dppx/x as-is, dpi and dpcm
/// converted (1dppx = 96dpi). Unitless is invalid.
fn media_resolution_dppx(value: &str) -> Option<f32> {
    let v = value.trim().to_ascii_lowercase();
    for (suffix, scale) in [
        ("dppx", 1.0),
        ("dpcm", 2.54 / 96.0),
        ("dpi", 1.0 / 96.0),
        ("x", 1.0),
    ] {
        if let Some(num) = v.strip_suffix(suffix) {
            return num.trim().parse::<f32>().ok().map(|n| n * scale);
        }
    }
    None
}

/// `aspect-ratio` value: `<ratio>` (`16/9`, spaces allowed) or
/// a plain number, as width/height.
fn media_ratio(value: &str) -> Option<f32> {
    let v = value.trim();
    if let Some((a, b)) = v.split_once('/') {
        let (a, b) = (a.trim().parse::<f32>().ok()?, b.trim().parse::<f32>().ok()?);
        (b != 0.0).then_some(a / b)
    } else {
        v.parse::<f32>().ok()
    }
}

impl MediaQuery {
    pub fn matches(&self, env: &MediaEnv) -> bool {
        let type_ok = match self.media_type.as_deref() {
            None | Some("all") | Some("screen") => true,
            // print/speech and unknown types never match a screen render.
            Some(_) => false,
        };
        let features_ok = self
            .features
            .iter()
            .all(|(name, value)| media_feature_matches(name, value, env));
        let matched = type_ok && features_ok;
        if self.negate {
            !matched
        } else {
            matched
        }
    }
}

/// Evaluate one `(feature: value)` leaf. Unknown features and
/// invalid values never match — including under a `!` negation
/// leaf, matching the spec rule that an unknown feature turns
/// the whole query into `not all` rather than something a
/// surrounding `not` can rescue.
fn media_feature_matches(name: &str, value: &str, env: &MediaEnv) -> bool {
    let (negated, name) = match name.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, name),
    };
    match media_feature_value(name, value, env) {
        Some(matched) => matched != negated,
        None => false,
    }
}

/// `None` = unknown feature or invalid value.
fn media_feature_value(name: &str, value: &str, env: &MediaEnv) -> Option<bool> {
    let v = value.trim().to_ascii_lowercase();
    // Range leaf: `width>` / `aspect-ratio<=` / `resolution=`.
    for op in [">=", "<=", ">", "<", "="] {
        if let Some(base) = name.strip_suffix(op) {
            let have = media_range_quantity(base, env)?;
            let want = media_range_value(base, &v, env)?;
            return Some(match op {
                ">=" => have >= want,
                "<=" => have <= want,
                ">" => have > want,
                "<" => have < want,
                _ => (have - want).abs() < media_epsilon(base),
            });
        }
    }
    // min-/max- prefixed range features.
    for (prefix, is_min) in [("min-", true), ("max-", false)] {
        if let Some(base) = name.strip_prefix(prefix) {
            let have = media_range_quantity(base, env)?;
            let want = media_range_value(base, &v, env)?;
            return Some(if is_min { have >= want } else { have <= want });
        }
    }
    // Exact range features and boolean context (`(width)`).
    if let Some(have) = media_range_quantity(name, env) {
        if v.is_empty() {
            return Some(have != 0.0);
        }
        let want = media_range_value(name, &v, env)?;
        return Some((have - want).abs() < media_epsilon(name));
    }
    // Discrete features: the value this shell actually has.
    // Boolean context follows each feature's own rule (e.g.
    // `(prefers-reduced-motion)` means `reduce`, `(hover)`
    // means `hover`, `(forced-colors)` means `active`).
    let (actual, boolean): (&str, bool) = match name {
        "orientation" => (
            if env.height >= env.width {
                "portrait"
            } else {
                "landscape"
            },
            true,
        ),
        "prefers-color-scheme" => (if env.dark { "dark" } else { "light" }, true),
        "prefers-reduced-motion" => (
            if env.reduced_motion {
                "reduce"
            } else {
                "no-preference"
            },
            env.reduced_motion,
        ),
        "hover" | "any-hover" => ("hover", true),
        "pointer" | "any-pointer" => ("fine", true),
        "update" => ("fast", true),
        "overflow-block" | "overflow-inline" => ("scroll", true),
        "display-mode" => ("browser", true),
        "forced-colors" => ("none", false),
        "inverted-colors" => ("none", false),
        "prefers-contrast" => ("no-preference", false),
        "prefers-reduced-transparency" | "prefers-reduced-data" => ("no-preference", false),
        "scripting" => ("enabled", true),
        "color-gamut" => ("srgb", true),
        "dynamic-range" => ("standard", true),
        _ => return None,
    };
    if v.is_empty() {
        Some(boolean)
    } else if is_known_discrete_value(name, &v) {
        Some(v == actual)
    } else {
        None
    }
}

/// Valid keyword values per discrete feature, so a typo'd value
/// is invalid (never matches, even negated) instead of merely
/// unequal.
fn is_known_discrete_value(name: &str, v: &str) -> bool {
    let known: &[&str] = match name {
        "orientation" => &["portrait", "landscape"],
        "prefers-color-scheme" => &["dark", "light"],
        "prefers-reduced-motion" | "prefers-reduced-transparency" | "prefers-reduced-data" => {
            &["reduce", "no-preference"]
        }
        "hover" | "any-hover" => &["hover", "none"],
        "pointer" | "any-pointer" => &["fine", "coarse", "none"],
        "update" => &["fast", "slow", "none"],
        "overflow-block" | "overflow-inline" => &["scroll", "paged", "optional-paged", "none"],
        "display-mode" => &[
            "browser",
            "fullscreen",
            "minimal-ui",
            "picture-in-picture",
            "standalone",
            "window-controls-overlay",
        ],
        "forced-colors" => &["active", "none"],
        "inverted-colors" => &["inverted", "none"],
        "prefers-contrast" => &["more", "less", "custom", "no-preference"],
        "scripting" => &["enabled", "initial-only", "none"],
        "color-gamut" => &["srgb", "p3", "rec2020"],
        "dynamic-range" => &["standard", "high"],
        _ => return false,
    };
    known.contains(&v)
}

/// Current value of a range-type feature, if `name` is one.
/// `color` is bits per component of the 8-bit framebuffer;
/// `monochrome`/`color-index`/`grid` are honestly zero on
/// this color, non-indexed, non-grid display.
fn media_range_quantity(name: &str, env: &MediaEnv) -> Option<f32> {
    Some(match name {
        "width" => env.width,
        "height" => env.height,
        "aspect-ratio" => {
            if env.height == 0.0 {
                return None;
            }
            env.width / env.height
        }
        "resolution" => env.resolution_dppx,
        "color" => 8.0,
        "monochrome" | "color-index" | "grid" => 0.0,
        _ => return None,
    })
}

fn media_range_value(base: &str, value: &str, env: &MediaEnv) -> Option<f32> {
    match base {
        "width" | "height" => media_length_px(value, env),
        "aspect-ratio" => media_ratio(value),
        "resolution" => media_resolution_dppx(value),
        "color" | "monochrome" | "color-index" | "grid" => {
            // Integer features; grid only ever takes 0/1.
            let n: f32 = value.trim().parse().ok()?;
            (n.fract() == 0.0 && n >= 0.0).then_some(n)
        }
        _ => None,
    }
}

fn media_epsilon(base: &str) -> f32 {
    match base {
        "aspect-ratio" => 0.01,
        "resolution" => 0.001,
        "width" | "height" => 0.5,
        _ => 0.001,
    }
}

impl MediaQueryList {
    pub fn matches(&self, env: &MediaEnv) -> bool {
        self.0.iter().any(|q| q.matches(env))
    }

    /// AND-combine two lists (nested `@media`, `media=` attribute
    /// plus an inner `@media`). A query-level `not` (type
    /// negation) cannot merge by feature union; those
    /// combinations drop (return None). Condition-level `not`
    /// already folded into `!` leaves at parse time, so it
    /// combines fine.
    fn and(&self, other: &MediaQueryList) -> Option<MediaQueryList> {
        let mut out = Vec::new();
        for a in &self.0 {
            for b in &other.0 {
                if a.negate || b.negate {
                    return None;
                }
                let media_type = match (&a.media_type, &b.media_type) {
                    (Some(x), Some(y)) if x != y && x != "all" && y != "all" => {
                        continue; // e.g. screen and print: never
                    }
                    (Some(x), _) if x != "all" => Some(x.clone()),
                    (_, Some(y)) => Some(y.clone()),
                    _ => None,
                };
                let mut features = a.features.clone();
                features.extend(b.features.iter().cloned());
                out.push(MediaQuery {
                    negate: false,
                    media_type,
                    features,
                });
            }
        }
        Some(MediaQueryList(out))
    }
}

/// One media-condition alternative: leaves ANDed together.
/// A condition is a list of alternatives (ORed) — the DNF the
/// parser expands `and`/`or`/`not` into.
type MediaAlternative = Vec<(String, String)>;

const MEDIA_INVALID: (&str, &str) = ("__invalid__", "");
/// DNF expansion caps: a pathological condition degrades to
/// never-match instead of exploding combinatorially.
const MEDIA_MAX_ALTERNATIVES: usize = 64;
const MEDIA_MAX_LEAVES: usize = 512;
/// Condition nesting cap (`not not not ...`, `((((...))))`):
/// the condition parser recurses per level, so a hostile
/// stylesheet could overflow the stack; past the cap the
/// condition degrades to never-match like the DNF caps.
const MEDIA_MAX_DEPTH: usize = 32;

fn media_dnf_capped(alternatives: Vec<MediaAlternative>) -> Vec<MediaAlternative> {
    let leaves: usize = alternatives.iter().map(|a| a.len()).sum();
    if alternatives.len() > MEDIA_MAX_ALTERNATIVES || leaves > MEDIA_MAX_LEAVES {
        vec![vec![(MEDIA_INVALID.0.into(), MEDIA_INVALID.1.into())]]
    } else {
        alternatives
    }
}

fn media_dnf_and(a: Vec<MediaAlternative>, b: Vec<MediaAlternative>) -> Vec<MediaAlternative> {
    let mut out = Vec::new();
    for left in &a {
        for right in &b {
            let mut merged = left.clone();
            merged.extend(right.iter().cloned());
            out.push(merged);
        }
    }
    media_dnf_capped(out)
}

fn media_dnf_not(alternatives: Vec<MediaAlternative>) -> Vec<MediaAlternative> {
    // ¬(A ∨ B) = ¬A ∧ ¬B, and ¬(leaf ∧ leaf) = ¬leaf ∨ ¬leaf:
    // pick one negated leaf from each alternative.
    let mut out: Vec<MediaAlternative> = vec![Vec::new()];
    for alternative in &alternatives {
        if alternative.is_empty() {
            // Negating a true alternative: false overall.
            return vec![vec![(MEDIA_INVALID.0.into(), MEDIA_INVALID.1.into())]];
        }
        let mut next = Vec::new();
        for partial in &out {
            for (name, value) in alternative {
                let mut extended = partial.clone();
                let negated = match name.strip_prefix('!') {
                    Some(rest) => rest.to_string(),
                    None => format!("!{name}"),
                };
                extended.push((negated, value.clone()));
                next.push(extended);
            }
        }
        out = media_dnf_capped(next);
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
enum MediaToken {
    Word(String),
    /// Parenthesized group, inner text verbatim.
    Group(String),
}

fn media_tokenize(text: &str) -> Vec<MediaToken> {
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        if ch == '(' {
            let mut depth = 1;
            let mut inner = String::new();
            for c in chars.by_ref() {
                if c == '(' {
                    depth += 1;
                } else if c == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                inner.push(c);
            }
            tokens.push(MediaToken::Group(inner));
        } else {
            let mut word = String::new();
            word.push(ch);
            while chars
                .peek()
                .is_some_and(|c| !c.is_whitespace() && *c != '(' && *c != ')')
            {
                word.push(chars.next().unwrap());
            }
            tokens.push(MediaToken::Word(word));
        }
    }
    tokens
}

/// Parse a media condition token stream (`and` binds tighter
/// than `or`; the spec forbids mixing them unparenthesized,
/// this parser accepts it with that precedence rather than
/// dropping a rule a site clearly meant).
fn media_parse_condition(tokens: &[MediaToken], depth: usize) -> Vec<MediaAlternative> {
    fn parse_or(tokens: &[MediaToken], pos: &mut usize, depth: usize) -> Vec<MediaAlternative> {
        let mut alternatives = parse_and(tokens, pos, depth);
        while matches!(tokens.get(*pos), Some(MediaToken::Word(w)) if w == "or") {
            *pos += 1;
            alternatives.extend(parse_and(tokens, pos, depth));
            alternatives = media_dnf_capped(alternatives);
        }
        alternatives
    }
    fn parse_and(tokens: &[MediaToken], pos: &mut usize, depth: usize) -> Vec<MediaAlternative> {
        let mut alternatives = parse_unary(tokens, pos, depth);
        while matches!(tokens.get(*pos), Some(MediaToken::Word(w)) if w == "and") {
            *pos += 1;
            alternatives = media_dnf_and(alternatives, parse_unary(tokens, pos, depth));
        }
        alternatives
    }
    fn parse_unary(tokens: &[MediaToken], pos: &mut usize, depth: usize) -> Vec<MediaAlternative> {
        if depth > MEDIA_MAX_DEPTH {
            *pos = tokens.len();
            return vec![vec![(MEDIA_INVALID.0.into(), MEDIA_INVALID.1.into())]];
        }
        match tokens.get(*pos) {
            Some(MediaToken::Word(w)) if w == "not" => {
                *pos += 1;
                media_dnf_not(parse_unary(tokens, pos, depth + 1))
            }
            Some(MediaToken::Group(inner)) => {
                *pos += 1;
                media_parse_group(inner, depth + 1)
            }
            _ => {
                // Stray word / missing operand: never matches,
                // and consume it so parsing terminates.
                if *pos < tokens.len() {
                    *pos += 1;
                }
                vec![vec![(MEDIA_INVALID.0.into(), MEDIA_INVALID.1.into())]]
            }
        }
    }
    let mut pos = 0;
    let alternatives = parse_or(tokens, &mut pos, depth);
    if pos != tokens.len() {
        // Trailing junk the grammar did not consume.
        return vec![vec![(MEDIA_INVALID.0.into(), MEDIA_INVALID.1.into())]];
    }
    alternatives
}

/// A parenthesized group is either a feature leaf
/// (`(min-width: 600px)`, `(hover)`, `(400px <= width)`) or a
/// nested condition (`((hover) or (pointer: coarse))`,
/// `(not (color))`).
fn media_parse_group(inner: &str, depth: usize) -> Vec<MediaAlternative> {
    let inner = inner.trim();
    if inner.is_empty() {
        return vec![vec![(MEDIA_INVALID.0.into(), MEDIA_INVALID.1.into())]];
    }
    // Range leaf first: `(width >= 600px)` has no colon, and a
    // calc() value may contain operators that are not ranges —
    // parse_media_range only fires when a range feature name
    // is an operand.
    if let Some(leaves) = parse_media_range(inner) {
        return vec![leaves];
    }
    if let Some((name, value)) = inner.split_once(':') {
        let name = name.trim();
        // A nested condition never has a bare feature name
        // before its first colon; `(not (a: b))` starts with
        // a keyword/paren, so this stays unambiguous.
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return vec![vec![(name.to_string(), value.trim().to_string())]];
        }
    }
    if inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        // Boolean-context feature: `(hover)`, `(width)`.
        return vec![vec![(inner.to_string(), String::new())]];
    }
    media_parse_condition(&media_tokenize(inner), depth)
}

/// Range leaves for `(width >= 600px)`, `(600px < width)`,
/// `(400px <= width <= 900px)` (double-ended, either
/// direction, strict or inclusive per operator — exact, not
/// approximated to the inclusive bound), `(width = 800px)`,
/// and the same over height/aspect-ratio/resolution.
/// Returns None when no range feature is an operand (the
/// group may be a nested condition instead); a malformed
/// range over a real feature yields the invalid leaf.
fn parse_media_range(inner: &str) -> Option<MediaAlternative> {
    // Split into operands and operators at paren depth 0, so
    // operators inside calc(...) stay part of the value.
    let mut operands: Vec<String> = Vec::new();
    let mut operators: Vec<&'static str> = Vec::new();
    let mut current = String::new();
    let mut chars = inner.chars().peekable();
    let mut depth = 0i32;
    while let Some(ch) = chars.next() {
        match ch {
            '(' => {
                depth += 1;
                current.push(ch);
            }
            ')' => {
                depth -= 1;
                current.push(ch);
            }
            '>' | '<' | '=' if depth == 0 => {
                operands.push(current.trim().to_string());
                current = String::new();
                if ch != '=' && chars.peek() == Some(&'=') {
                    chars.next();
                    operators.push(if ch == '>' { ">=" } else { "<=" });
                } else {
                    operators.push(match ch {
                        '>' => ">",
                        '<' => "<",
                        _ => "=",
                    });
                }
            }
            _ => current.push(ch),
        }
    }
    operands.push(current.trim().to_string());
    if operators.is_empty() {
        return None;
    }
    let is_range_feature = |s: &str| {
        matches!(
            s,
            "width" | "height" | "aspect-ratio" | "resolution" | "color" | "monochrome"
        )
    };
    let invalid = || Some(vec![(MEDIA_INVALID.0.into(), MEDIA_INVALID.1.into())]);
    let flip = |op: &'static str| match op {
        ">=" => "<=",
        "<=" => ">=",
        ">" => "<",
        "<" => ">",
        _ => "=",
    };
    match operands.len() {
        2 => {
            let (lhs, rhs) = (&operands[0], &operands[1]);
            if is_range_feature(lhs) && !is_range_feature(rhs) && !rhs.is_empty() {
                Some(vec![(format!("{lhs}{}", operators[0]), rhs.clone())])
            } else if is_range_feature(rhs) && !is_range_feature(lhs) && !lhs.is_empty() {
                Some(vec![(format!("{rhs}{}", flip(operators[0])), lhs.clone())])
            } else if is_range_feature(lhs) || is_range_feature(rhs) {
                invalid()
            } else {
                None
            }
        }
        3 => {
            // Double-ended: feature in the middle, both
            // operators pointing the same way (`400px <= width
            // <= 900px` or `900px >= width >= 400px`).
            let feature = &operands[1];
            if !is_range_feature(feature) {
                return if operands.iter().any(|o| is_range_feature(o)) {
                    invalid()
                } else {
                    None
                };
            }
            let (op1, op2) = (operators[0], operators[1]);
            let same_direction = matches!(
                (op1, op2),
                ("<", "<")
                    | ("<", "<=")
                    | ("<=", "<")
                    | ("<=", "<=")
                    | (">", ">")
                    | (">", ">=")
                    | (">=", ">")
                    | (">=", ">=")
            );
            if !same_direction || operands[0].is_empty() || operands[2].is_empty() {
                return invalid();
            }
            Some(vec![
                (format!("{feature}{}", flip(op1)), operands[0].clone()),
                (format!("{feature}{op2}"), operands[2].clone()),
            ])
        }
        _ => {
            if operands.iter().any(|o| is_range_feature(o)) {
                invalid()
            } else {
                None
            }
        }
    }
}

/// Parse a media query list: `screen and (min-width: 600px)`,
/// `(prefers-color-scheme: dark)`, `not print`, `only screen
/// ...`, plus Media Queries 4 conditions: `or` between
/// parenthesized conditions, `not (hover: none)` inside an
/// `and` chain, nested parenthesized conditions, range
/// syntax, viewport/absolute units and `calc()` lengths.
pub fn parse_media_query_list(text: &str) -> MediaQueryList {
    let mut queries = Vec::new();
    for part in split_top_level(text, ',') {
        let part = part.trim().to_ascii_lowercase();
        if part.is_empty() {
            continue;
        }
        let tokens = media_tokenize(&part);
        let mut pos = 0;
        let mut negate = false;
        let mut only = false;
        match tokens.get(pos) {
            Some(MediaToken::Word(w)) if w == "not" => {
                // `not` before a type negates the whole query;
                // `not (condition)` is a condition-level not.
                // Both parse the same here: the flag is folded
                // back into leaves below when there is no type.
                negate = true;
                pos += 1;
            }
            Some(MediaToken::Word(w)) if w == "only" => {
                only = true;
                pos += 1;
            }
            _ => {}
        }
        let mut media_type = None;
        if let Some(MediaToken::Word(w)) = tokens.get(pos) {
            if w != "and" && w != "or" && w != "not" {
                media_type = Some(w.clone());
                pos += 1;
            }
        }
        if only && media_type.is_none() {
            // `only` is only valid before a media type.
            queries.push(MediaQuery {
                negate: false,
                media_type: Some(MEDIA_INVALID.0.into()),
                features: Vec::new(),
            });
            continue;
        }
        // Optional `and` between type and condition.
        if media_type.is_some()
            && matches!(tokens.get(pos), Some(MediaToken::Word(w)) if w == "and")
        {
            pos += 1;
        }
        let alternatives = if pos < tokens.len() {
            media_parse_condition(&tokens[pos..], 0)
        } else {
            vec![Vec::new()]
        };
        if !negate {
            for features in alternatives {
                queries.push(MediaQuery {
                    negate: false,
                    media_type: media_type.clone(),
                    features,
                });
            }
        } else if media_type.is_none() {
            // not (A or B) folds into negated leaves.
            for features in media_dnf_not(alternatives) {
                queries.push(MediaQuery {
                    negate: false,
                    media_type: None,
                    features,
                });
            }
        } else if alternatives.len() == 1 {
            queries.push(MediaQuery {
                negate: true,
                media_type,
                features: alternatives.into_iter().next().unwrap(),
            });
        } else {
            // not (screen and (A or B)) = (not screen) or
            // not (A or B); the second half folds into leaves.
            queries.push(MediaQuery {
                negate: true,
                media_type,
                features: Vec::new(),
            });
            for features in media_dnf_not(alternatives) {
                queries.push(MediaQuery {
                    negate: false,
                    media_type: None,
                    features,
                });
            }
        }
    }
    if queries.is_empty() {
        queries.push(MediaQuery {
            negate: false,
            media_type: None,
            features: Vec::new(),
        });
    }
    MediaQueryList(queries)
}

/// Comments are stripped to this sentinel, not a space: a
/// comment is a token boundary but not whitespace, so
/// `.a/**/.b` is one compound while `@media/**/screen` keeps
/// its tokens apart. Authored NUL is preprocessed to U+FFFD
/// (CSS Syntax), so the sentinel cannot collide with input.
pub(crate) const COMMENT_SENTINEL: char = '\0';

pub(crate) fn trim_css(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || c == COMMENT_SENTINEL)
}

fn trim_css_start(text: &str) -> &str {
    text.trim_start_matches(|c: char| c.is_whitespace() || c == COMMENT_SENTINEL)
}

fn sentinel_to_space(text: &str) -> String {
    text.replace(COMMENT_SENTINEL, " ")
}

/// Byte length of the CSS escape at the start of `text`
/// (`text` starts with `\`), including a hex escape's optional
/// single whitespace terminator. `None` for a backslash-newline
/// (not a valid escape).
pub(crate) fn escape_span(text: &str) -> Option<usize> {
    let rest = text.strip_prefix('\\')?;
    let mut chars = rest.char_indices();
    let (_, first) = match chars.next() {
        Some(pair) => pair,
        None => return Some(1),
    };
    if first == '\n' || first == '\r' || first == '\u{c}' {
        return None;
    }
    if first.is_ascii_hexdigit() {
        let mut end = 1 + first.len_utf8();
        let mut count = 1;
        for (i, ch) in chars.by_ref() {
            if count < 6 && ch.is_ascii_hexdigit() {
                count += 1;
                end = 1 + i + ch.len_utf8();
            } else {
                // Optional single whitespace terminator; a
                // CRLF pair counts as one.
                if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\u{c}' {
                    end = 1 + i + ch.len_utf8();
                } else if ch == '\r' {
                    end = 1 + i + 1;
                    if rest[i + 1..].starts_with('\n') {
                        end += 1;
                    }
                }
                break;
            }
        }
        Some(end)
    } else {
        Some(1 + first.len_utf8())
    }
}

/// Decode the CSS escape at the start of `text` to its
/// character and byte length. Hex escapes decode to their code
/// point (NUL, surrogates, and values above U+10FFFF become
/// U+FFFD, per CSS Syntax); any other escaped character is
/// itself; a trailing backslash at EOF is U+FFFD.
pub(crate) fn decode_escape(text: &str) -> Option<(char, usize)> {
    let span = escape_span(text)?;
    let rest = &text[1..span];
    let mut chars = rest.chars();
    match chars.next() {
        None => Some(('\u{fffd}', span)),
        Some(first) if first.is_ascii_hexdigit() => {
            let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
            let value = u32::from_str_radix(&hex, 16).unwrap_or(0);
            let ch = if value == 0 || value > 0x10ffff {
                '\u{fffd}'
            } else {
                char::from_u32(value).unwrap_or('\u{fffd}')
            };
            Some((ch, span))
        }
        Some(first) => Some((first, span)),
    }
}

/// Decode a quoted CSS string at the start of `text`,
/// returning the value and the remainder. Escapes decode as in
/// idents; a backslash-newline is a line continuation; an
/// unescaped newline or EOF ends the (bad) string.
pub(crate) fn decode_css_string(text: &str) -> Option<(String, &str)> {
    let quote = text.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let mut out = String::new();
    let mut rest = &text[quote.len_utf8()..];
    loop {
        let mut chars = rest.char_indices();
        match chars.next() {
            None => return Some((out, "")),
            Some((_, ch)) if ch == quote => {
                return Some((out, &rest[quote.len_utf8()..]));
            }
            Some((_, '\n')) | Some((_, '\r')) => return Some((out, rest)),
            Some((_, '\\')) => {
                if rest.starts_with("\\\n") || rest.starts_with("\\\r") {
                    // Line continuation: both vanish (CRLF too).
                    let skip = if rest.starts_with("\\\r\n") { 3 } else { 2 };
                    rest = &rest[skip..];
                } else if rest.len() == 1 {
                    return Some((out, ""));
                } else {
                    let (ch, span) = decode_escape(rest)?;
                    out.push(ch);
                    rest = &rest[span..];
                }
            }
            Some((_, ch)) => {
                out.push(ch);
                rest = &rest[ch.len_utf8()..];
            }
        }
    }
}

/// Split on `sep` at paren/bracket depth 0 outside quotes and
/// escapes (an escaped separator or bracket is literal).
pub(crate) fn split_top_level(text: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth_paren = 0i32;
    let mut depth_bracket = 0i32;
    let mut quote: Option<char> = None;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                if ch == q || ch == '\n' {
                    quote = None;
                }
            }
            None => match ch {
                '\\' => {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                '"' | '\'' => quote = Some(ch),
                '(' => depth_paren += 1,
                ')' => depth_paren -= 1,
                '[' => depth_bracket += 1,
                ']' => depth_bracket -= 1,
                c if c == sep && depth_paren <= 0 && depth_bracket <= 0 => {
                    out.push(&text[start..i]);
                    start = i + ch.len_utf8();
                }
                _ => {}
            },
        }
        i += ch.len_utf8();
    }
    out.push(&text[start..]);
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct StyleRule {
    pub selector: Selector,
    pub declarations: Vec<(String, String)>,
    /// `!important` flag per declaration, parallel to
    /// `declarations` (same length; a short vec reads as
    /// all-normal for hand-built rules).
    pub important: Vec<bool>,
    /// `@media` condition guarding this rule, if any.
    pub media: Option<MediaQueryList>,
    /// Cascade layer path (`@layer a { @layer b }` is
    /// `["a", "b"]`); `None` is unlayered author style, which
    /// beats layered style for normal declarations and loses
    /// to it for `!important` ones. Anonymous layers carry a
    /// sentinel segment that no authored ident can collide with.
    pub layer: Option<Vec<String>>,
}

impl StyleRule {
    /// Declarations with priorities, in authored order.
    pub fn declarations_full(&self) -> Vec<Declaration> {
        self.declarations
            .iter()
            .enumerate()
            .map(|(i, (name, value))| Declaration {
                name: name.clone(),
                value: value.clone(),
                important: self.important.get(i).copied().unwrap_or(false),
            })
            .collect()
    }
}

/// One `@import` rule: target plus its layer / supports /
/// media conditions (Cascade 5 import grammar).
#[derive(Clone, Debug, PartialEq)]
pub struct CssImport {
    pub href: String,
    /// Layer the imported sheet's rules join; `None` imports
    /// unlayered. Anonymous import layers are already given a
    /// unique sentinel path at parse time.
    pub layer: Option<Vec<String>>,
    pub supports: Option<String>,
    pub media: Option<String>,
    /// Position in the importing sheet's layer order where the
    /// imported sheet's own layers belong.
    pub layer_order_index: usize,
}

/// Stylesheet size caps (hostile-page bounds): cascade cost
/// is rules x elements, and each selector in a list clones
/// the declaration block, so an uncapped sheet from a 2 MiB
/// body could hold ~100k rules. Past the caps, later rules
/// are dropped (labeled subset limit).
pub const MAX_CSS_RULES: usize = 32_768;
pub const MAX_FONT_FACES: usize = 256;
pub const MAX_CSS_IMPORTS: usize = 256;
/// Declaration-block cap, same reasoning (inline styles too).
pub const MAX_DECLARATIONS: usize = 4_096;
/// Distinct cascade layers per sheet; past this, rules in new
/// layers are dropped rather than letting layer comparison
/// grow unbounded.
pub const MAX_CSS_LAYERS: usize = 1_024;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StyleSheet {
    pub rules: Vec<StyleRule>,
    /// `@font-face` rules declared in this sheet (fetched by
    /// `Document::load_webfonts` -- see `crate::webfonts`).
    pub font_faces: Vec<crate::webfonts::FontFace>,
    /// `@import` rules in source order, expanded by
    /// `Document::load_external_stylesheets`.
    pub imports: Vec<CssImport>,
    /// `@keyframes` rules declared in this sheet, in source
    /// order (last same-name rule wins at lookup; see
    /// `crate::css_anim`). Rules nested in conditional group
    /// rules are collected unconditionally (labeled subset).
    pub keyframes: Vec<crate::css_anim::KeyframesRule>,
    /// Cascade layer paths in order of first creation
    /// (statement, block, or import), parents before children.
    /// This order, not source order of the rules inside, is
    /// what the cascade compares.
    pub layer_order: Vec<Vec<String>>,
    /// URL this sheet was fetched from, for resolving relative
    /// `@font-face` sources against the sheet (not the
    /// document). `None` for inline `<style>` (document base).
    pub base_url: Option<String>,
}

impl StyleSheet {
    /// Guard every rule with an extra media condition (the
    /// `media=` attribute on `<link>`/`<style>`).
    pub fn apply_media(&mut self, media: &MediaQueryList) {
        self.rules.retain_mut(|rule| match &rule.media {
            None => {
                rule.media = Some(media.clone());
                true
            }
            Some(existing) => match media.and(existing) {
                Some(combined) => {
                    rule.media = Some(combined);
                    true
                }
                None => false,
            },
        });
    }

    /// Record a layer path (and its parents) in creation
    /// order. Returns false past [`MAX_CSS_LAYERS`].
    fn register_layer(&mut self, path: &[String]) -> bool {
        for len in 1..=path.len() {
            let prefix = &path[..len];
            if !self.layer_order.iter().any(|p| p == prefix) {
                if self.layer_order.len() >= MAX_CSS_LAYERS {
                    return false;
                }
                self.layer_order.push(prefix.to_vec());
            }
        }
        true
    }
}

/// Parser state shared across one sheet: `@import` is only
/// valid before every other rule except `@charset` and empty
/// `@layer` statements, and anonymous layers need unique names.
#[derive(Default)]
struct CssParseState {
    seen_non_import_rule: bool,
    anon_layers: usize,
}

#[derive(Clone, Default)]
struct CssCtx {
    media: Option<MediaQueryList>,
    layer: Option<Vec<String>>,
    /// Enclosing style rule's selector-list text, for CSS
    /// nesting (`&` desugars to `:is(<parent>)`).
    parent: Option<String>,
}

/// Strip comments to the sentinel (string- and escape-aware,
/// so url("/*") and \/* survive as authored).
fn strip_css_comments(text: &str) -> String {
    let mut cleaned = String::with_capacity(text.len());
    let mut rest = text;
    let mut quote: Option<char> = None;
    while !rest.is_empty() {
        let ch = rest.chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    let span = escape_span(rest).unwrap_or(1);
                    cleaned.push_str(&rest[..span]);
                    rest = &rest[span..];
                    continue;
                }
                cleaned.push(ch);
                if ch == q || ch == '\n' {
                    quote = None;
                }
                rest = &rest[ch.len_utf8()..];
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    cleaned.push(ch);
                    rest = &rest[1..];
                } else if ch == '\\' {
                    let span = escape_span(rest).unwrap_or(1);
                    cleaned.push_str(&rest[..span]);
                    rest = &rest[span..];
                } else if rest.starts_with("/*") {
                    let end = rest[2..].find("*/").map(|i| i + 4).unwrap_or(rest.len());
                    cleaned.push(COMMENT_SENTINEL);
                    rest = &rest[end..];
                } else {
                    cleaned.push(ch);
                    rest = &rest[ch.len_utf8()..];
                }
            }
        }
    }
    cleaned
}

pub fn parse_css(css: &str) -> StyleSheet {
    // CSS Syntax preprocessing: NUL becomes U+FFFD, CRLF/CR
    // become LF, form feed becomes space.
    let mut preprocessed = String::with_capacity(css.len());
    let mut chars = css.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\0' => preprocessed.push('\u{fffd}'),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                preprocessed.push('\n');
            }
            '\u{c}' => preprocessed.push(' '),
            _ => preprocessed.push(ch),
        }
    }
    let cleaned = strip_css_comments(&preprocessed);
    let mut sheet = StyleSheet::default();
    let mut state = CssParseState::default();
    parse_css_block(&cleaned, &CssCtx::default(), &mut sheet, 0, &mut state);
    sheet
}

/// Find the matching `}` for a block starting just after its
/// `{` in `text`, quote- and escape-aware. Returns the body
/// and the remainder after the close; EOF closes the block
/// (CSS Syntax error recovery), so an unterminated final rule
/// still applies.
fn take_block(text: &str) -> (&str, &str) {
    let mut brace = 1i32;
    let mut quote: Option<char> = None;
    let mut i = 0usize;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                if ch == q || ch == '\n' {
                    quote = None;
                }
            }
            None => match ch {
                '\\' => {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                '"' | '\'' => quote = Some(ch),
                '{' => brace += 1,
                '}' => {
                    brace -= 1;
                    if brace == 0 {
                        return (&text[..i], &text[i + 1..]);
                    }
                }
                _ => {}
            },
        }
        i += ch.len_utf8();
    }
    (text, "")
}

/// Parse a dotted cascade-layer name (`a.b.c`, escapes allowed
/// per segment). Empty or malformed names are invalid.
fn parse_layer_name(text: &str) -> Option<Vec<String>> {
    let text = trim_css(text);
    if text.is_empty() {
        return None;
    }
    // Split on unescaped dots.
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap();
        if ch == '\\' {
            i += escape_span(&text[i..]).unwrap_or(1);
            continue;
        }
        if ch == '.' {
            segments.push(&text[start..i]);
            start = i + 1;
        }
        i += ch.len_utf8();
    }
    segments.push(&text[start..]);
    let mut path = Vec::new();
    for segment in segments {
        let segment = trim_css(segment);
        let (name, rest) = read_css_ident(segment)?;
        if !trim_css(rest).is_empty() {
            return None;
        }
        path.push(name);
    }
    Some(path)
}

fn anonymous_layer(state: &mut CssParseState) -> Vec<String> {
    state.anon_layers += 1;
    vec![format!("\0anon{}", state.anon_layers)]
}

/// Desugar a nested selector against its parent selector-list
/// text: `&` becomes `:is(<parent>)` (which is exactly the
/// specificity and matching the nesting spec defines), and a
/// selector without `&` gets the implicit descendant
/// combinator (a leading explicit combinator is kept).
fn desugar_nested(parent: &str, nested: &str) -> String {
    let mut out = String::new();
    let mut found = false;
    let mut quote: Option<char> = None;
    let mut bracket = 0i32;
    let mut rest = nested;
    while !rest.is_empty() {
        let ch = rest.chars().next().unwrap();
        match quote {
            Some(q) => {
                out.push(ch);
                if ch == '\\' {
                    if let Some(next) = rest[ch.len_utf8()..].chars().next() {
                        out.push(next);
                        rest = &rest[ch.len_utf8() + next.len_utf8()..];
                        continue;
                    }
                }
                if ch == q || ch == '\n' {
                    quote = None;
                }
                rest = &rest[ch.len_utf8()..];
            }
            None => {
                if ch == '\\' {
                    let span = escape_span(rest).unwrap_or(1);
                    out.push_str(&rest[..span]);
                    rest = &rest[span..];
                } else if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    out.push(ch);
                    rest = &rest[ch.len_utf8()..];
                } else if ch == '[' {
                    bracket += 1;
                    out.push(ch);
                    rest = &rest[1..];
                } else if ch == ']' {
                    bracket -= 1;
                    out.push(ch);
                    rest = &rest[1..];
                } else if ch == '&' && bracket <= 0 {
                    found = true;
                    out.push_str(":is(");
                    out.push_str(parent);
                    out.push(')');
                    rest = &rest[1..];
                } else {
                    out.push(ch);
                    rest = &rest[ch.len_utf8()..];
                }
            }
        }
    }
    if found {
        out
    } else {
        format!(":is({parent}) {nested}")
    }
}

/// Emit one declaration chunk as rules for every selector in
/// the list (all-or-nothing was validated by the caller).
fn emit_declaration_chunk(
    selectors: &[Selector],
    decl_text: &str,
    ctx: &CssCtx,
    sheet: &mut StyleSheet,
) {
    let decls = parse_declarations_full(decl_text);
    if decls.is_empty() {
        return;
    }
    for selector in selectors {
        if sheet.rules.len() >= MAX_CSS_RULES {
            return;
        }
        sheet.rules.push(StyleRule {
            selector: selector.clone(),
            declarations: decls
                .iter()
                .map(|d| (d.name.clone(), d.value.clone()))
                .collect(),
            important: decls.iter().map(|d| d.important).collect(),
            media: ctx.media.clone(),
            layer: ctx.layer.clone(),
        });
    }
}

/// Parse a selector list: every selector must be valid or the
/// whole list (and its rule) is invalid.
fn parse_selector_list(text: &str) -> Option<Vec<Selector>> {
    let mut selectors = Vec::new();
    for one in split_top_level(text, ',') {
        selectors.push(parse_selector(trim_css(one))?);
        if selectors.len() > MAX_CSS_RULES {
            break;
        }
    }
    if selectors.is_empty() {
        None
    } else {
        Some(selectors)
    }
}

/// Parse a style rule body: declaration chunks interleaved
/// with nested rules (CSS Nesting). Chunk order around nested
/// rules is preserved by emitting each chunk as its own rule.
fn parse_style_body(
    body: &str,
    selector_text: &str,
    ctx: &CssCtx,
    sheet: &mut StyleSheet,
    depth: usize,
    state: &mut CssParseState,
) {
    if depth > 32 {
        return;
    }
    let Some(selectors) = parse_selector_list(selector_text) else {
        return;
    };
    let mut decl_start = 0usize;
    let mut segment_start = 0usize;
    let mut quote: Option<char> = None;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut i = 0usize;
    while i < body.len() {
        let ch = body[i..].chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    i += escape_span(&body[i..]).unwrap_or(1);
                    continue;
                }
                if ch == q || ch == '\n' {
                    quote = None;
                }
            }
            None => match ch {
                '\\' => {
                    i += escape_span(&body[i..]).unwrap_or(1);
                    continue;
                }
                '"' | '\'' => quote = Some(ch),
                '(' => paren += 1,
                ')' => paren -= 1,
                '[' => bracket += 1,
                ']' => bracket -= 1,
                ';' if paren <= 0 && bracket <= 0 => {
                    segment_start = i + 1;
                }
                '{' if paren <= 0 && bracket <= 0 => {
                    let segment = trim_css(&body[segment_start..i]);
                    // A custom property value may carry a
                    // `{...}` block; that brace is value, not
                    // a nested rule.
                    let is_custom_decl = segment.starts_with("--")
                        && segment
                            .split_once(':')
                            .is_some_and(|(name, _)| !trim_css(name).contains(char::is_whitespace));
                    let (nested_body, after) = take_block(&body[i + 1..]);
                    let after_index = body.len() - after.len();
                    if is_custom_decl {
                        i = after_index;
                        continue;
                    }
                    emit_declaration_chunk(
                        &selectors,
                        &body[decl_start..segment_start],
                        ctx,
                        sheet,
                    );
                    // Re-dispatch the nested rule through the
                    // block parser with this rule as parent, so
                    // nested @media/@layer/@supports and style
                    // rules share one code path.
                    let synthetic = format!("{segment} {{{nested_body}}}");
                    let mut nested_ctx = ctx.clone();
                    nested_ctx.parent = Some(selector_text.to_string());
                    parse_css_block(&synthetic, &nested_ctx, sheet, depth + 1, state);
                    i = after_index;
                    decl_start = i;
                    segment_start = i;
                    continue;
                }
                _ => {}
            },
        }
        i += ch.len_utf8();
    }
    emit_declaration_chunk(&selectors, &body[decl_start..], ctx, sheet);
}

/// Recursive rule-block parser: style rules (with nesting),
/// `@media` / `@supports` / `@layer` / `@container` nesting,
/// `@font-face`, `@keyframes`, `@import` and `@layer`
/// statements; other at-rules (`@page`, `@scope`,
/// `@starting-style`, unknown) are skipped whole, labeled.
fn parse_css_block(
    css: &str,
    ctx: &CssCtx,
    sheet: &mut StyleSheet,
    depth: usize,
    state: &mut CssParseState,
) {
    if depth > 32 {
        return;
    }
    let mut rest = css;
    loop {
        if sheet.rules.len() >= MAX_CSS_RULES {
            return;
        }
        // Stray closers/semicolons and CDO/CDC tokens are
        // skipped; the following rule still parses.
        loop {
            rest = trim_css_start(rest);
            if let Some(stripped) = rest
                .strip_prefix('}')
                .or_else(|| rest.strip_prefix(';'))
                .or_else(|| rest.strip_prefix("<!--"))
                .or_else(|| rest.strip_prefix("-->"))
            {
                rest = stripped;
            } else {
                break;
            }
        }
        if rest.is_empty() {
            return;
        }
        // Prelude ends at '{' (block), ';' (statement), or a
        // stray '}' (discard the segment).
        let mut quote: Option<char> = None;
        let mut paren = 0i32;
        let mut bracket = 0i32;
        let mut end: Option<(usize, char)> = None;
        let mut i = 0usize;
        while i < rest.len() {
            let ch = rest[i..].chars().next().unwrap();
            match quote {
                Some(q) => {
                    if ch == '\\' {
                        i += escape_span(&rest[i..]).unwrap_or(1);
                        continue;
                    }
                    if ch == q || ch == '\n' {
                        quote = None;
                    }
                }
                None => match ch {
                    '\\' => {
                        i += escape_span(&rest[i..]).unwrap_or(1);
                        continue;
                    }
                    '"' | '\'' => quote = Some(ch),
                    '(' => paren += 1,
                    ')' => paren -= 1,
                    '[' => bracket += 1,
                    ']' => bracket -= 1,
                    '{' | ';' | '}' if paren <= 0 && bracket <= 0 => {
                        end = Some((i, ch));
                        break;
                    }
                    _ => {}
                },
            }
            i += ch.len_utf8();
        }
        let Some((idx, kind)) = end else {
            // EOF: a trailing declaration chunk inside a nested
            // conditional, or a trailing @layer/@import
            // statement, still counts; anything else is dropped.
            let tail = trim_css(rest);
            if tail.starts_with('@') {
                handle_css_statement(tail, ctx, sheet, depth, state);
            } else if let Some(parent) = &ctx.parent {
                if let Some(selectors) = parse_selector_list(parent) {
                    emit_declaration_chunk(&selectors, tail, ctx, sheet);
                }
            }
            return;
        };
        let prelude = trim_css(&rest[..idx]);
        if kind == ';' {
            handle_css_statement(prelude, ctx, sheet, depth, state);
            rest = &rest[idx + 1..];
            continue;
        }
        if kind == '}' {
            rest = &rest[idx + 1..];
            continue;
        }
        let (body, after) = take_block(&rest[idx + 1..]);
        rest = after;

        if let Some(at) = prelude.strip_prefix('@') {
            let Some((name, after_name)) = read_css_ident(at) else {
                state.seen_non_import_rule = true;
                continue;
            };
            let name = name.to_ascii_lowercase();
            let after_name = trim_css(after_name);
            match name.as_str() {
                "font-face" if ctx.parent.is_none() => {
                    state.seen_non_import_rule = true;
                    if sheet.font_faces.len() < MAX_FONT_FACES {
                        if let Some(face) =
                            crate::webfonts::font_face_from_declarations(&parse_declarations(body))
                        {
                            sheet.font_faces.push(face);
                        }
                    }
                }
                "media" => {
                    state.seen_non_import_rule = true;
                    let inner = parse_media_query_list(&sentinel_to_space(after_name));
                    let combined = match &ctx.media {
                        None => Some(inner),
                        Some(outer) => outer.and(&inner),
                    };
                    if let Some(combined) = combined {
                        let mut inner_ctx = ctx.clone();
                        inner_ctx.media = Some(combined);
                        parse_css_block(body, &inner_ctx, sheet, depth + 1, state);
                    }
                }
                "supports" => {
                    state.seen_non_import_rule = true;
                    if supports_condition(&sentinel_to_space(after_name)) {
                        parse_css_block(body, ctx, sheet, depth + 1, state);
                    }
                }
                "layer" => {
                    state.seen_non_import_rule = true;
                    let segments = if after_name.is_empty() {
                        anonymous_layer(state)
                    } else {
                        match parse_layer_name(after_name) {
                            Some(segments) => segments,
                            None => continue,
                        }
                    };
                    let mut path = ctx.layer.clone().unwrap_or_default();
                    path.extend(segments);
                    if sheet.register_layer(&path) {
                        let mut inner_ctx = ctx.clone();
                        inner_ctx.layer = Some(path);
                        parse_css_block(body, &inner_ctx, sheet, depth + 1, state);
                    }
                }
                "container" => {
                    state.seen_non_import_rule = true;
                    // Container queries are approximated against
                    // the viewport (no per-element container
                    // size yet).
                    let cond = sentinel_to_space(after_name);
                    let features: Vec<String> = cond
                        .split('(')
                        .skip(1)
                        .filter_map(|s| s.split(')').next())
                        .map(|f| format!("({})", f.trim()))
                        .collect();
                    if features.is_empty() {
                        parse_css_block(body, ctx, sheet, depth + 1, state);
                    } else {
                        let inner = parse_media_query_list(&features.join(" and "));
                        let combined = match &ctx.media {
                            None => Some(inner),
                            Some(outer) => outer.and(&inner),
                        };
                        if let Some(combined) = combined {
                            let mut inner_ctx = ctx.clone();
                            inner_ctx.media = Some(combined);
                            parse_css_block(body, &inner_ctx, sheet, depth + 1, state);
                        }
                    }
                }
                "keyframes" | "-webkit-keyframes" => {
                    state.seen_non_import_rule = true;
                    let keyframe_name = sentinel_to_space(after_name);
                    let keyframe_name = keyframe_name.trim();
                    if sheet.keyframes.len() < crate::css_anim::MAX_KEYFRAMES_RULES {
                        if let Some(rule) = crate::css_anim::parse_keyframes(keyframe_name, body) {
                            sheet.keyframes.push(rule);
                        }
                    }
                }
                // @page, @scope, @starting-style, @import with a
                // block, unknown at-rules: skipped whole.
                _ => {
                    state.seen_non_import_rule = true;
                    continue;
                }
            }
        } else if prelude.is_empty() {
            continue;
        } else {
            state.seen_non_import_rule = true;
            let selector_text = match &ctx.parent {
                Some(parent) => {
                    // Bound desugaring blowup from hostile
                    // nesting; past this the nested rule drops.
                    if parent.len() + prelude.len() > 32_768 {
                        continue;
                    }
                    desugar_nested(parent, prelude)
                }
                None => prelude.to_string(),
            };
            parse_style_body(body, &selector_text, ctx, sheet, depth, state);
        }
    }
}

/// One `;`-terminated statement: `@import`, `@layer a, b;`,
/// `@charset`/`@namespace` (skipped), or a declaration chunk
/// inside a nested conditional rule.
fn handle_css_statement(
    prelude: &str,
    ctx: &CssCtx,
    sheet: &mut StyleSheet,
    depth: usize,
    state: &mut CssParseState,
) {
    if let Some(at) = prelude.strip_prefix('@') {
        let Some((name, after_name)) = read_css_ident(at) else {
            state.seen_non_import_rule = true;
            return;
        };
        let name = name.to_ascii_lowercase();
        let after_name = trim_css(after_name);
        match name.as_str() {
            "import" => {
                // Only at the top of the sheet, before every
                // rule except @charset and @layer statements.
                if depth == 0
                    && ctx.parent.is_none()
                    && ctx.layer.is_none()
                    && !state.seen_non_import_rule
                    && sheet.imports.len() < MAX_CSS_IMPORTS
                {
                    if let Some(import) = parse_import(after_name, sheet, state) {
                        sheet.imports.push(import);
                    }
                }
            }
            "layer" => {
                // Order statement: register every named layer
                // (relative to the enclosing layer). An invalid
                // name invalidates the whole statement.
                let mut paths = Vec::new();
                for one in split_top_level(after_name, ',') {
                    match parse_layer_name(one) {
                        Some(segments) => {
                            let mut path = ctx.layer.clone().unwrap_or_default();
                            path.extend(segments);
                            paths.push(path);
                        }
                        None => return,
                    }
                }
                for path in &paths {
                    sheet.register_layer(path);
                }
            }
            "charset" => {}
            _ => {
                state.seen_non_import_rule = true;
            }
        }
    } else if let Some(parent) = &ctx.parent {
        if let Some(selectors) = parse_selector_list(parent) {
            emit_declaration_chunk(&selectors, prelude, ctx, sheet);
        }
    }
}

/// `@import "x.css"`, `@import url(x.css) layer(name)
/// supports(display: flex) screen;` -> the import rule.
fn parse_import(
    after_name: &str,
    sheet: &mut StyleSheet,
    state: &mut CssParseState,
) -> Option<CssImport> {
    let rest = trim_css(after_name);
    let (href, mut rest) = if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("url(") {
        let inner = &rest[4..];
        let close = find_paren_close(&format!("({inner}"))?;
        // `close` indexes the synthetic '('; the real close
        // paren is at 3 + close in `rest`.
        let inside = trim_css(&inner[..close - 1]);
        let href = if inside.starts_with(['"', '\'']) {
            decode_css_string(inside)?.0
        } else {
            sentinel_to_space(inside).trim().to_string()
        };
        (href, &rest[3 + close + 1..])
    } else if rest.starts_with(['"', '\'']) {
        let (href, after) = decode_css_string(rest)?;
        (href, after)
    } else {
        return None;
    };
    if href.is_empty() {
        return None;
    }
    let mut layer: Option<Vec<String>> = None;
    let mut supports: Option<String> = None;
    loop {
        rest = trim_css(rest);
        if rest.len() >= 5
            && rest[..5].eq_ignore_ascii_case("layer")
            && (rest.len() == 5 || rest[5..].starts_with(['(', ' ', '\t', '\n', COMMENT_SENTINEL]))
            && layer.is_none()
        {
            let after = trim_css(&rest[5..]);
            if let Some(paren) = after.strip_prefix('(') {
                let close = find_paren_close(&format!("({paren}"))?;
                let path = parse_layer_name(&paren[..close - 1])?;
                sheet.register_layer(&path);
                layer = Some(path);
                rest = &after[close + 1..];
            } else {
                let path = anonymous_layer(state);
                sheet.register_layer(&path);
                layer = Some(path);
                rest = after;
            }
        } else if rest.len() >= 9
            && rest[..9].eq_ignore_ascii_case("supports(")
            && supports.is_none()
        {
            let after = &rest[8..];
            let close = find_paren_close(after)?;
            supports = Some(sentinel_to_space(&after[1..close]));
            rest = &after[close + 1..];
        } else {
            break;
        }
    }
    let media = {
        let media = sentinel_to_space(trim_css(rest));
        let media = media.trim();
        if media.is_empty() {
            None
        } else {
            Some(media.to_string())
        }
    };
    let layer_order_index = match &layer {
        Some(path) => sheet
            .layer_order
            .iter()
            .position(|p| p == path)
            .map(|i| i + 1)
            .unwrap_or(sheet.layer_order.len()),
        None => sheet.layer_order.len(),
    };
    Some(CssImport {
        href,
        layer,
        supports,
        media,
        layer_order_index,
    })
}

/// Properties `apply_declarations` understands (keep in
/// sync). Shared by `@supports` evaluation and the CSSOM
/// surface: a known-but-unset property reads as "" on
/// `element.style`, an unknown one as `undefined`, and
/// `@supports (prop: value)` is true exactly for these
/// (plus custom properties).
pub const KNOWN_PROPERTIES: &[&str] = &[
    "color",
    "background",
    "background-color",
    "font-size",
    "font-weight",
    "font-style",
    "font-family",
    "text-align",
    "text-decoration",
    "line-height",
    "display",
    "visibility",
    "width",
    "height",
    "min-width",
    "max-width",
    "min-height",
    "max-height",
    "margin",
    "margin-top",
    "margin-right",
    "margin-bottom",
    "margin-left",
    "padding",
    "padding-top",
    "padding-right",
    "padding-bottom",
    "padding-left",
    "border",
    "border-width",
    "border-color",
    "flex-direction",
    "flex-wrap",
    "justify-content",
    "align-items",
    "align-self",
    "align-content",
    "gap",
    "row-gap",
    "column-gap",
    "flex",
    "flex-grow",
    "flex-shrink",
    "flex-basis",
    "order",
    "grid-template-columns",
    "grid-template-rows",
    "grid-column",
    "grid-row",
    "float",
    "clear",
    "position",
    "top",
    "right",
    "bottom",
    "left",
    "inset",
    "z-index",
    "overflow",
    "overflow-x",
    "overflow-y",
    "contain",
    "contain-intrinsic-size",
    "contain-intrinsic-width",
    "contain-intrinsic-height",
    "flex-flow",
    "grid-area",
    "grid-column-end",
    "grid-row-end",
    "grid-column-start",
    "grid-row-start",
    "grid-template-areas",
    "grid-auto-flow",
    "justify-items",
    "justify-self",
    "place-items",
    "place-content",
    "place-self",
    "border-top",
    "border-bottom",
    "border-radius",
    "border-top-left-radius",
    "border-top-right-radius",
    "border-bottom-right-radius",
    "border-bottom-left-radius",
    "border-start-start-radius",
    "border-start-end-radius",
    "border-end-end-radius",
    "border-end-start-radius",
    "animation",
    "animation-name",
    "animation-duration",
    "animation-delay",
    "animation-timing-function",
    "animation-iteration-count",
    "animation-direction",
    "animation-fill-mode",
    "animation-play-state",
    "transition",
    "transition-property",
    "transition-duration",
    "transition-delay",
    "transition-timing-function",
    "opacity",
    "text-transform",
    "content",
    "text-decoration-line",
];

pub fn is_known_property(name: &str) -> bool {
    KNOWN_PROPERTIES.contains(&name)
}

/// CSSOM `CSS.escape()`: serialize an identifier per CSSOM
/// "serialize an identifier" (NUL becomes U+FFFD, control
/// chars and a leading digit become code-point escapes, a
/// lone `-` is escaped, other punctuation is backslash-escaped).
pub fn css_escape(ident: &str) -> String {
    let chars: Vec<char> = ident.chars().collect();
    let mut out = String::new();
    for (index, &c) in chars.iter().enumerate() {
        let cp = c as u32;
        if cp == 0 {
            out.push('\u{FFFD}');
        } else if (0x01..=0x1f).contains(&cp)
            || cp == 0x7f
            || (index == 0 && c.is_ascii_digit())
            || (index == 1 && c.is_ascii_digit() && chars[0] == '-')
        {
            out.push_str(&format!("\\{cp:x} "));
        } else if index == 0 && c == '-' && chars.len() == 1 {
            out.push_str("\\-");
        } else if cp >= 0x80 || c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('\\');
            out.push(c);
        }
    }
    out
}

/// CSSOM `CSS.supports()` against what this engine actually
/// applies: the two-argument `(property, value)` form and the
/// one-argument condition form (`(display: flex)`,
/// `selector(...)`, `not`/`and`/`or` combinations) share the
/// `@supports` evaluator, so script and stylesheet agree.
/// A known property with an empty/unbalanced value is false;
/// custom properties accept any balanced value.
pub fn css_supports(property_or_condition: &str, value: Option<&str>) -> bool {
    match value {
        Some(value) => {
            let property = property_or_condition.trim().to_ascii_lowercase();
            let value = value.trim();
            if value.is_empty() || !balanced_css_value(value) {
                return false;
            }
            if is_custom_property_name(&property) {
                return true;
            }
            is_known_property(&property)
        }
        None => {
            let condition = property_or_condition.trim();
            !condition.is_empty() && supports_condition(condition)
        }
    }
}

fn balanced_css_value(value: &str) -> bool {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == '\\' {
                    let _ = chars.next();
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                ';' => return false,
                _ => {}
            },
        }
    }
    depth == 0 && quote.is_none()
}

/// Split `cond` on a top-level (paren depth 0) word
/// operator (`" or "` / `" and "`), iteratively so long
/// operator chains do not recurse.
fn split_supports_word<'a>(cond: &'a str, word: &str) -> Vec<&'a str> {
    let bytes = cond.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;
    while i + word.len() <= cond.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        if depth == 0 && cond[i..].starts_with(word) {
            parts.push(&cond[start..i]);
            i += word.len();
            start = i;
            continue;
        }
        i += 1;
    }
    parts.push(&cond[start..]);
    parts
}

/// True when `cond` is one fully parenthesized group:
/// the opening paren's match is the final character.
fn supports_fully_parenthesized(cond: &str) -> bool {
    if !(cond.starts_with('(') && cond.ends_with(')')) {
        return false;
    }
    let mut depth = 0i32;
    for (i, b) in cond.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return i == cond.len() - 1;
                }
            }
            _ => {}
        }
    }
    false
}

fn supports_condition(cond: &str) -> bool {
    supports_condition_depth(cond, 0)
}

/// `@supports` evaluation with hostile-input bounds:
/// `not` chains and `and`/`or` chains are iterative, and
/// parenthesized-group nesting past 32 levels degrades to
/// false (never-match) instead of recursing to the
/// stylesheet size cap and overflowing the stack. The
/// same bound covers `CSS.supports()`, which shares this
/// evaluator.
fn supports_condition_depth(cond: &str, mut depth: usize) -> bool {
    let mut cond = cond.trim();
    let mut negated = false;
    loop {
        // `not` parity, iteratively (`not not not ...`).
        while let Some(inner) = cond.strip_prefix("not ") {
            negated = !negated;
            cond = inner.trim();
        }
        // Top-level `or` / `and` (`and` binds tighter, as
        // before): split iteratively, evaluate each operand
        // one level down.
        let ors = split_supports_word(cond, " or ");
        if ors.len() > 1 {
            return negated
                ^ ors
                    .iter()
                    .any(|part| supports_condition_depth(part, depth + 1));
        }
        let ands = split_supports_word(cond, " and ");
        if ands.len() > 1 {
            return negated
                ^ ands
                    .iter()
                    .all(|part| supports_condition_depth(part, depth + 1));
        }
        if let Some(inner) = cond
            .strip_prefix("selector(")
            .and_then(|s| s.strip_suffix(')'))
        {
            return negated ^ parse_selector(inner.trim()).is_some();
        }
        if supports_fully_parenthesized(cond) {
            // Fully parenthesized sub-condition, e.g.
            // ((display: flex)) or ((a) and (b)). A value
            // containing parens, e.g. (transform:
            // rotate(1deg)), is not fully parenthesized
            // around a condition and falls through to the
            // property test below once unwrapped.
            let inner = cond[1..cond.len() - 1].trim();
            if inner.starts_with('(') || inner.starts_with("not ") {
                depth += 1;
                if depth > 32 {
                    return false;
                }
                cond = inner;
                continue;
            }
            return negated ^ supports_property_test(inner);
        }
        return negated ^ supports_property_test(cond);
    }
}

/// The `(property: value)` / `(property)` leaf test.
fn supports_property_test(inner: &str) -> bool {
    let property = inner
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    // Custom properties are supported (any `--name` test, and
    // a `var()` value on a known property below, since the
    // property check is what this evaluator decides).
    if is_custom_property_name(&property) {
        return true;
    }
    is_known_property(&property)
}

/// Functional pseudo-class nesting cap (`:not(:is(:has(...)))`),
/// so hostile stylesheets cannot overflow the parser/matcher
/// stack. Past the cap the selector is dropped, never guessed.
const MAX_SELECTOR_DEPTH: usize = 32;
/// Compound-selector (combinator chain) cap: matching
/// recurses once per compound with descendant backtracking,
/// so `div div div ...` to the stylesheet size cap would
/// overflow the stack and worse. Past the cap the selector
/// is invalid (rule dropped), like a parse error.
const MAX_SELECTOR_PARTS: usize = 64;

pub(crate) fn parse_selector(text: &str) -> Option<Selector> {
    // Selectors from JS / @supports may carry comments too.
    let cleaned = strip_css_comments(text);
    parse_selector_inner(&cleaned, false, true, 0)
}

/// `in_has`: inside a `:has()` argument, where nested `:has`
/// is invalid (Selectors 4). `allow_pseudo_element`: only a
/// top-level complex selector may carry one, as its final
/// component; inside `:not`/`:is`/`:where`/`:has`/`:nth-*(of)`
/// arguments pseudo-elements are invalid.
fn parse_selector_inner(
    text: &str,
    in_has: bool,
    allow_pseudo_element: bool,
    depth: usize,
) -> Option<Selector> {
    if depth > MAX_SELECTOR_DEPTH {
        return None;
    }
    let text = trim_css(text);
    if text.is_empty() {
        return None;
    }
    // Tokenize into compounds and combinators at depth 0.
    // Escapes are literal (an escaped space/combinator/bracket
    // is part of the compound, and a hex escape's whitespace
    // terminator is consumed by the escape), quotes protect
    // their contents, and comment sentinels vanish without
    // becoming a descendant combinator.
    #[derive(Debug)]
    enum Tok {
        Compound(String),
        Combinator(Combinator),
    }
    let mut toks: Vec<Tok> = Vec::new();
    let mut current = String::new();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut quote: Option<char> = None;
    let mut rest = text;
    let flush = |current: &mut String, toks: &mut Vec<Tok>| {
        if !trim_css(current).is_empty() {
            toks.push(Tok::Compound(trim_css(current).to_string()));
        }
        current.clear();
    };
    while !rest.is_empty() {
        let ch = rest.chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    let span = escape_span(rest).unwrap_or(1);
                    current.push_str(&rest[..span]);
                    rest = &rest[span..];
                    continue;
                }
                current.push(ch);
                if ch == q || ch == '\n' {
                    quote = None;
                }
                rest = &rest[ch.len_utf8()..];
                continue;
            }
            None => {}
        }
        match ch {
            COMMENT_SENTINEL => {
                rest = &rest[1..];
            }
            '\\' => {
                let span = escape_span(rest)?;
                current.push_str(&rest[..span]);
                rest = &rest[span..];
            }
            '"' | '\'' => {
                quote = Some(ch);
                current.push(ch);
                rest = &rest[1..];
            }
            '(' => {
                paren += 1;
                current.push(ch);
                rest = &rest[1..];
            }
            ')' => {
                paren -= 1;
                current.push(ch);
                rest = &rest[1..];
            }
            '[' => {
                bracket += 1;
                current.push(ch);
                rest = &rest[1..];
            }
            ']' => {
                bracket -= 1;
                current.push(ch);
                rest = &rest[1..];
            }
            '|' if paren == 0 && bracket == 0 && rest.starts_with("||") => {
                flush(&mut current, &mut toks);
                if matches!(toks.last(), Some(Tok::Combinator(Combinator::Descendant))) {
                    toks.pop();
                }
                toks.push(Tok::Combinator(Combinator::Column));
                rest = &rest[2..];
            }
            '>' | '+' | '~' if paren == 0 && bracket == 0 => {
                flush(&mut current, &mut toks);
                // Replace a pending descendant combinator.
                if matches!(toks.last(), Some(Tok::Combinator(Combinator::Descendant))) {
                    toks.pop();
                }
                toks.push(Tok::Combinator(match ch {
                    '>' => Combinator::Child,
                    '+' => Combinator::AdjacentSibling,
                    _ => Combinator::GeneralSibling,
                }));
                rest = &rest[1..];
            }
            c if c.is_whitespace() && paren == 0 && bracket == 0 => {
                let had_compound = !trim_css(&current).is_empty();
                flush(&mut current, &mut toks);
                if had_compound && !matches!(toks.last(), Some(Tok::Combinator(_))) {
                    toks.push(Tok::Combinator(Combinator::Descendant));
                }
                rest = &rest[ch.len_utf8()..];
            }
            _ => {
                current.push(ch);
                rest = &rest[ch.len_utf8()..];
            }
        }
    }
    if quote.is_some() || paren != 0 || bracket != 0 {
        return None;
    }
    flush(&mut current, &mut toks);
    if matches!(toks.last(), Some(Tok::Combinator(Combinator::Descendant))) {
        toks.pop();
    }
    if toks
        .iter()
        .filter(|tok| matches!(tok, Tok::Compound(_)))
        .count()
        > MAX_SELECTOR_PARTS
    {
        return None;
    }
    // Validate alternation compound (combinator compound)*.
    let mut parts = Vec::new();
    let mut combinators = Vec::new();
    let mut specificity = (0u32, 0u32, 0u32);
    let mut expect_compound = true;
    for tok in toks {
        match tok {
            Tok::Compound(text) => {
                if !expect_compound {
                    return None;
                }
                let (simple, spec) = parse_compound(&text, in_has, allow_pseudo_element, depth)?;
                specificity.0 = specificity.0.saturating_add(spec.0);
                specificity.1 = specificity.1.saturating_add(spec.1);
                specificity.2 = specificity.2.saturating_add(spec.2);
                parts.push(simple);
                expect_compound = false;
            }
            Tok::Combinator(c) => {
                if expect_compound {
                    return None;
                }
                combinators.push(c);
                expect_compound = true;
            }
        }
    }
    if parts.is_empty() || expect_compound {
        return None;
    }
    // A pseudo-element is only valid in the final compound.
    if parts[..parts.len() - 1]
        .iter()
        .any(|part| part.has_pseudo_element)
    {
        return None;
    }
    Some(Selector {
        parts,
        combinators,
        specificity,
    })
}

/// Read a CSS identifier (CSS Syntax "consume an ident
/// sequence"): escapes decode (hex included), the first
/// character must be a letter, `_`, non-ASCII, an escape, or
/// `-` followed by one of those or another `-` (so `--` and
/// `-a` are idents, `-`, `-1`, and `123` are not).
fn read_css_ident(text: &str) -> Option<(String, &str)> {
    fn is_name_start(ch: char) -> bool {
        ch.is_ascii_alphabetic() || ch == '_' || (ch as u32) >= 0x80
    }
    fn is_name_char(ch: char) -> bool {
        is_name_start(ch) || ch.is_ascii_digit() || ch == '-'
    }
    let mut name = String::new();
    let mut rest = text;
    // First unit, with ident-start validation.
    if let Some(stripped) = rest.strip_prefix('-') {
        name.push('-');
        rest = stripped;
        if let Some(stripped) = rest.strip_prefix('-') {
            name.push('-');
            rest = stripped;
        } else if rest.starts_with('\\') {
            let (ch, span) = decode_escape(rest)?;
            name.push(ch);
            rest = &rest[span..];
        } else {
            let ch = rest.chars().next()?;
            if !is_name_start(ch) {
                return None;
            }
            name.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    } else if rest.starts_with('\\') {
        let (ch, span) = decode_escape(rest)?;
        name.push(ch);
        rest = &rest[span..];
    } else {
        let ch = rest.chars().next()?;
        if !is_name_start(ch) {
            return None;
        }
        name.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    while !rest.is_empty() {
        if rest.starts_with('\\') {
            let (ch, span) = decode_escape(rest)?;
            name.push(ch);
            rest = &rest[span..];
        } else {
            let ch = rest.chars().next().unwrap();
            if !is_name_char(ch) {
                break;
            }
            name.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    Some((name, rest))
}

fn parse_compound(
    text: &str,
    in_has: bool,
    allow_pseudo_element: bool,
    depth: usize,
) -> Option<(SimpleSelector, (u32, u32, u32))> {
    let mut simple = SimpleSelector {
        tag: None,
        classes: Vec::new(),
        ids: Vec::new(),
        attrs: Vec::new(),
        pseudos: Vec::new(),
        has_pseudo_element: false,
    };
    let mut spec = (0u32, 0u32, 0u32);
    let mut rest = text;
    // Optional type/universal selector with an optional
    // namespace prefix: `*|div` and `|div` match this DOM's
    // no-namespace elements; `ns|div` is valid but never
    // matches (no namespace declarations are modeled).
    let mut named_namespace = false;
    if let Some(stripped) = rest.strip_prefix("*|") {
        rest = stripped;
    } else if let Some(stripped) = rest.strip_prefix('|') {
        rest = stripped;
    } else if !rest.starts_with(['.', '#', '[', ':']) {
        // `ns|div` / `ns|*`: an ident directly followed by a
        // single `|` (not the column combinator, already
        // tokenized away at depth 0).
        if let Some((ns, after)) = read_css_ident(rest) {
            if let Some(stripped) = after.strip_prefix('|') {
                if !stripped.starts_with('|') {
                    named_namespace = true;
                    let _ = ns;
                    rest = stripped;
                }
            }
        }
    }
    if let Some(stripped) = rest.strip_prefix('*') {
        simple.tag = Some(if named_namespace {
            "\0ns\0*".into()
        } else {
            "*".into()
        });
        rest = stripped;
    } else if !rest.starts_with(['.', '#', '[', ':']) {
        let (tag, after) = read_css_ident(rest)?;
        spec.2 += 1;
        simple.tag = Some(if named_namespace {
            format!("\0ns\0{}", tag.to_ascii_lowercase())
        } else {
            tag.to_ascii_lowercase()
        });
        rest = after;
    } else if named_namespace {
        // `ns|.class` has no type selector: invalid.
        return None;
    }
    while !rest.is_empty() {
        // A pseudo-element must be the final component.
        if simple.has_pseudo_element {
            return None;
        }
        match rest.chars().next()? {
            '.' => {
                let (name, after) = read_css_ident(&rest[1..])?;
                spec.1 += 1;
                simple.classes.push(name);
                rest = after;
            }
            '#' => {
                let (name, after) = read_css_ident(&rest[1..])?;
                spec.0 += 1;
                simple.ids.push(name);
                rest = after;
            }
            '[' => {
                let close = find_attr_close(rest)?;
                let attr = parse_attr_selector(&rest[1..close])?;
                spec.1 += 1;
                simple.attrs.push(attr);
                rest = &rest[close + 1..];
            }
            ':' => {
                let pseudo_element = rest.starts_with("::");
                let start = if pseudo_element { 2 } else { 1 };
                let (name, after) = read_css_ident(&rest[start..])?;
                let name = name.to_ascii_lowercase();
                let (arg, after) = if after.starts_with('(') {
                    let close = find_paren_close(after)?;
                    (Some(&after[1..close]), &after[close + 1..])
                } else {
                    (None, after)
                };
                if pseudo_element || matches!(name.as_str(), "before" | "after") {
                    // ::before/::after generate content boxes
                    // (string/attr content). Other pseudo-
                    // elements (first-line, selection, slotted,
                    // part, ...) generate boxes this engine does
                    // not create; the rule does not apply.
                    // Pseudo-elements take no argument here
                    // except the functional ones below, and are
                    // invalid inside functional pseudo-classes.
                    if !allow_pseudo_element {
                        return None;
                    }
                    let functional = matches!(
                        name.as_str(),
                        "slotted"
                            | "part"
                            | "highlight"
                            | "view-transition-old"
                            | "view-transition-new"
                            | "view-transition-group"
                            | "view-transition-image-pair"
                    );
                    if functional != arg.is_some() {
                        return None;
                    }
                    spec.2 += 1;
                    simple.has_pseudo_element = true;
                    simple.pseudos.push(match name.as_str() {
                        "before" => PseudoClass::Before,
                        "after" => PseudoClass::After,
                        _ => PseudoClass::Never,
                    });
                } else {
                    let (pseudo, pseudo_spec) = parse_pseudo(&name, arg, in_has, depth)?;
                    spec.0 = spec.0.saturating_add(pseudo_spec.0);
                    spec.1 = spec.1.saturating_add(pseudo_spec.1);
                    spec.2 = spec.2.saturating_add(pseudo_spec.2);
                    simple.pseudos.push(pseudo);
                }
                rest = after;
            }
            _ => return None,
        }
    }
    Some((simple, spec))
}

fn find_attr_close(text: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut i = 1usize;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                if ch == q || ch == '\n' {
                    quote = None;
                }
            }
            None => match ch {
                '\\' => {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                '"' | '\'' => quote = Some(ch),
                ']' => return Some(i),
                _ => {}
            },
        }
        i += ch.len_utf8();
    }
    None
}

fn find_paren_close(text: &str) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut bracket = 0i32;
    let mut i = 0usize;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                if ch == q || ch == '\n' {
                    quote = None;
                }
            }
            None => match ch {
                '\\' => {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                '"' | '\'' => quote = Some(ch),
                '[' => bracket += 1,
                ']' => bracket -= 1,
                '(' if bracket <= 0 => depth += 1,
                ')' if bracket <= 0 => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            },
        }
        i += ch.len_utf8();
    }
    None
}

fn parse_attr_selector(inner: &str) -> Option<AttrSelector> {
    let inner = trim_css(inner);
    // Optional namespace prefix, as for type selectors.
    let (named_namespace, inner) = if let Some(stripped) = inner.strip_prefix("*|") {
        (false, trim_css(stripped))
    } else if inner.starts_with('|') && !inner.starts_with("|=") {
        (false, trim_css(&inner[1..]))
    } else {
        (false, inner)
    };
    let (name, rest) = read_css_ident(inner)?;
    let (named_namespace, name, rest) =
        if !named_namespace && rest.starts_with('|') && !rest.starts_with("|=") {
            let (attr_name, after) = read_css_ident(trim_css(&rest[1..]))?;
            (true, attr_name, after)
        } else {
            (named_namespace, name, rest)
        };
    let name = if named_namespace {
        format!("\0ns\0{}", name.to_ascii_lowercase())
    } else {
        name.to_ascii_lowercase()
    };
    let rest = trim_css(rest);
    if rest.is_empty() {
        return Some(AttrSelector {
            name,
            op: AttrOp::Exists,
            value: String::new(),
            insensitive: false,
        });
    }
    let (op, rest) = if let Some(r) = rest.strip_prefix("~=") {
        (AttrOp::Includes, r)
    } else if let Some(r) = rest.strip_prefix("|=") {
        (AttrOp::DashMatch, r)
    } else if let Some(r) = rest.strip_prefix("^=") {
        (AttrOp::Prefix, r)
    } else if let Some(r) = rest.strip_prefix("$=") {
        (AttrOp::Suffix, r)
    } else if let Some(r) = rest.strip_prefix("*=") {
        (AttrOp::Substring, r)
    } else if let Some(r) = rest.strip_prefix('=') {
        (AttrOp::Equals, r)
    } else {
        return None;
    };
    let rest = trim_css(rest);
    let (value, rest) = if rest.starts_with(['"', '\'']) {
        let (value, after) = decode_css_string(rest)?;
        (value, trim_css(after))
    } else {
        let (value, after) = read_css_ident(rest)?;
        (value, trim_css(after))
    };
    let insensitive = if rest.is_empty() {
        false
    } else {
        // The `i`/`s` modifier is an ident (escapes allowed)
        // and must be the whole remainder.
        let (modifier, after) = read_css_ident(rest)?;
        if !trim_css(after).is_empty() {
            return None;
        }
        match modifier.to_ascii_lowercase().as_str() {
            "i" => true,
            "s" => false,
            _ => return None,
        }
    };
    Some(AttrSelector {
        name,
        op,
        value,
        insensitive,
    })
}

/// The An+B microsyntax (Selectors 4): `odd`, `even`, a bare
/// integer, or `[+-]?<digits>?n` with an optional signed
/// offset. Whitespace may surround the offset sign, but not
/// split a sign from its digits/`n`, nor digits from `n`.
fn parse_an_plus_b(arg: &str) -> Option<(i32, i32)> {
    let arg = trim_css(arg);
    let lower = arg.to_ascii_lowercase();
    match lower.as_str() {
        "odd" => return Some((2, 1)),
        "even" => return Some((2, 0)),
        _ => {}
    }
    let clamp = |v: i64| v.clamp(-1_000_000, 1_000_000) as i32;
    let bytes = arg.as_bytes();
    let mut i = 0usize;
    let mut sign = 1i64;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        if bytes[i] == b'-' {
            sign = -1;
        }
        i += 1;
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let digits = &arg[digits_start..i];
    if i >= bytes.len() {
        // Bare integer (sign already consumed).
        if digits.is_empty() {
            return None;
        }
        return Some((0, clamp(sign * digits.parse::<i64>().ok()?)));
    }
    if bytes[i] != b'n' && bytes[i] != b'N' {
        return None;
    }
    let a = if digits.is_empty() {
        sign
    } else {
        sign * digits.parse::<i64>().ok()?
    };
    i += 1;
    // Optional offset: whitespace, a sign, optional whitespace,
    // digits, optional trailing whitespace. Nothing else.
    let rest = arg[i..].trim_start_matches(|c: char| c.is_whitespace() || c == COMMENT_SENTINEL);
    if rest.is_empty() {
        return Some((clamp(a), 0));
    }
    let (offset_sign, rest) = if let Some(r) = rest.strip_prefix('+') {
        (1i64, r)
    } else if let Some(r) = rest.strip_prefix('-') {
        (-1i64, r)
    } else {
        return None;
    };
    let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == COMMENT_SENTINEL);
    let rest = trim_css(rest);
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((clamp(a), clamp(offset_sign * rest.parse::<i64>().ok()?)))
}

/// `:nth-*(<an+b> [of <selector-list>]?)`. The `of` list is
/// only valid for `:nth-child`/`:nth-last-child`.
fn parse_nth(
    arg: &str,
    allow_of: bool,
    in_has: bool,
    depth: usize,
) -> Option<((i32, i32), Option<Vec<Selector>>, (u32, u32, u32))> {
    // Find a top-level whitespace-delimited `of` word.
    let mut of_at: Option<usize> = None;
    let mut quote: Option<char> = None;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut i = 0usize;
    while i < arg.len() {
        let ch = arg[i..].chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    i += escape_span(&arg[i..]).unwrap_or(1);
                    continue;
                }
                if ch == q || ch == '\n' {
                    quote = None;
                }
            }
            None => match ch {
                '\\' => {
                    i += escape_span(&arg[i..]).unwrap_or(1);
                    continue;
                }
                '"' | '\'' => quote = Some(ch),
                '(' => paren += 1,
                ')' => paren -= 1,
                '[' => bracket += 1,
                ']' => bracket -= 1,
                _ if paren <= 0
                    && bracket <= 0
                    && (arg[i..].starts_with("of ")
                        || arg[i..].starts_with("of\t")
                        || arg[i..].starts_with("of\n")
                        || arg[i..].starts_with("of\0"))
                    && i > 0
                    && arg[..i].ends_with(|c: char| c.is_whitespace() || c == COMMENT_SENTINEL) =>
                {
                    of_at = Some(i);
                    break;
                }
                _ => {}
            },
        }
        i += ch.len_utf8();
    }
    let (anb_text, of_text) = match of_at {
        Some(at) => (&arg[..at], Some(trim_css(&arg[at + 2..]))),
        None => (arg, None),
    };
    let anb = parse_an_plus_b(anb_text)?;
    match of_text {
        None => Some((anb, None, (0, 1, 0))),
        Some(of_text) => {
            if !allow_of || of_text.is_empty() {
                return None;
            }
            let mut selectors = Vec::new();
            for one in split_top_level(of_text, ',') {
                selectors.push(parse_selector_inner(
                    trim_css(one),
                    in_has,
                    false,
                    depth + 1,
                )?);
            }
            let max_spec = selectors
                .iter()
                .map(|s| s.specificity)
                .max()
                .unwrap_or((0, 0, 0));
            Some((
                anb,
                Some(selectors),
                (max_spec.0, max_spec.1 + 1, max_spec.2),
            ))
        }
    }
}

fn parse_pseudo(
    name: &str,
    arg: Option<&str>,
    in_has: bool,
    depth: usize,
) -> Option<(PseudoClass, (u32, u32, u32))> {
    let class_spec = (0, 1, 0);
    // Non-functional pseudo-classes reject an argument;
    // functional ones require it. Both are invalid selectors
    // otherwise, never silently reinterpreted.
    let simple = |p: PseudoClass| {
        if arg.is_none() {
            Some((p, class_spec))
        } else {
            None
        }
    };
    match name {
        "root" => simple(PseudoClass::Root),
        "scope" => simple(PseudoClass::Scope),
        "empty" => simple(PseudoClass::Empty),
        "first-child" => simple(PseudoClass::FirstChild),
        "last-child" => simple(PseudoClass::LastChild),
        "only-child" => simple(PseudoClass::OnlyChild),
        "first-of-type" => simple(PseudoClass::FirstOfType),
        "last-of-type" => simple(PseudoClass::LastOfType),
        "only-of-type" => simple(PseudoClass::OnlyOfType),
        "checked" => simple(PseudoClass::Checked),
        "default" => simple(PseudoClass::DefaultChecked),
        "disabled" => simple(PseudoClass::Disabled),
        "enabled" => simple(PseudoClass::Enabled),
        "required" => simple(PseudoClass::Required),
        "optional" => simple(PseudoClass::Optional),
        "read-only" => simple(PseudoClass::ReadOnly),
        "read-write" => simple(PseudoClass::ReadWrite),
        "link" | "any-link" => simple(PseudoClass::Link),
        "defined" => simple(PseudoClass::Defined),
        "open" => simple(PseudoClass::Open),
        "placeholder-shown" => simple(PseudoClass::PlaceholderShown),
        // Dynamic / interaction / shadow / page state: valid
        // selectors that never match a static render, so
        // `:not(:hover)` still works.
        "hover" | "focus" | "active" | "visited" | "target" | "focus-within" | "focus-visible"
        | "valid" | "invalid" | "in-range" | "out-of-range" | "indeterminate" | "autofill"
        | "user-valid" | "user-invalid" | "fullscreen" | "modal" | "popover-open"
        | "picture-in-picture" | "playing" | "paused" | "seeking" | "buffering" | "stalled"
        | "muted" | "locked" | "current" | "past" | "future" | "first" | "last" | "left"
        | "right" | "blank" => simple(PseudoClass::Never),
        "host" => {
            // :host optionally takes a compound selector.
            match arg {
                None => Some((PseudoClass::Never, class_spec)),
                Some(arg) => {
                    parse_selector_inner(trim_css(arg), in_has, false, depth + 1)?;
                    Some((PseudoClass::Never, class_spec))
                }
            }
        }
        "host-context" | "state" | "nth-col" | "nth-last-col" => {
            arg?;
            Some((PseudoClass::Never, class_spec))
        }
        "lang" => {
            let arg = arg?;
            let mut ranges = Vec::new();
            for one in split_top_level(arg, ',') {
                let one = trim_css(one);
                let range = if one.starts_with(['"', '\'']) {
                    let (value, after) = decode_css_string(one)?;
                    if !trim_css(after).is_empty() {
                        return None;
                    }
                    value
                } else if one == "*" {
                    "*".to_string()
                } else {
                    let (value, after) = read_css_ident(one)?;
                    if !trim_css(after).is_empty() {
                        return None;
                    }
                    value
                };
                if range.is_empty() {
                    return None;
                }
                ranges.push(range.to_ascii_lowercase());
            }
            if ranges.is_empty() {
                return None;
            }
            Some((PseudoClass::Lang(ranges), class_spec))
        }
        "dir" => {
            let arg = trim_css(arg?);
            let (value, after) = read_css_ident(arg)?;
            if !trim_css(after).is_empty() {
                return None;
            }
            match value.to_ascii_lowercase().as_str() {
                "ltr" => Some((PseudoClass::Dir(false), class_spec)),
                "rtl" => Some((PseudoClass::Dir(true), class_spec)),
                _ => None,
            }
        }
        "nth-child" => {
            let ((a, b), of, spec) = parse_nth(arg?, true, in_has, depth)?;
            Some((PseudoClass::NthChild(a, b, of), spec))
        }
        "nth-last-child" => {
            let ((a, b), of, spec) = parse_nth(arg?, true, in_has, depth)?;
            Some((PseudoClass::NthLastChild(a, b, of), spec))
        }
        "nth-of-type" => {
            let ((a, b), _, spec) = parse_nth(arg?, false, in_has, depth)?;
            Some((PseudoClass::NthOfType(a, b), spec))
        }
        "nth-last-of-type" => {
            let ((a, b), _, spec) = parse_nth(arg?, false, in_has, depth)?;
            Some((PseudoClass::NthLastOfType(a, b), spec))
        }
        "not" | "is" | "where" | "matches" => {
            let arg = arg?;
            if trim_css(arg).is_empty() {
                return None;
            }
            // :is/:where/:matches take a forgiving selector
            // list (invalid entries drop, the rest still
            // match); :not does not, and forgiveness does not
            // rescue a nested :has inside :has.
            let forgiving = name != "not" && !in_has;
            let mut inner = Vec::new();
            for one in split_top_level(arg, ',') {
                match parse_selector_inner(trim_css(one), in_has, false, depth + 1) {
                    Some(selector) => inner.push(selector),
                    None if forgiving => {}
                    None => return None,
                }
            }
            let max_spec = inner
                .iter()
                .map(|s| s.specificity)
                .max()
                .unwrap_or((0, 0, 0));
            match name {
                "not" => {
                    if inner.is_empty() {
                        return None;
                    }
                    Some((PseudoClass::Not(inner), max_spec))
                }
                "where" => Some((PseudoClass::Where(inner), (0, 0, 0))),
                _ => Some((PseudoClass::Is(inner), max_spec)),
            }
        }
        "has" => {
            // :has() cannot nest inside itself (Selectors 4).
            if in_has {
                return None;
            }
            let arg = arg?;
            let mut inner = Vec::new();
            for one in split_top_level(arg, ',') {
                let one = trim_css(one);
                if one.is_empty() {
                    return None;
                }
                // Relative selector: an optional leading combinator
                // anchors the complex selector to the :has element;
                // no combinator means descendant. A doubled or
                // trailing combinator fails in parse_selector_inner.
                // Unlike :is(), an invalid argument invalidates the
                // whole :has() (not a forgiving list).
                let (combinator, rest) = match one.chars().next() {
                    Some('>') => (Combinator::Child, trim_css(&one[1..])),
                    Some('+') => (Combinator::AdjacentSibling, trim_css(&one[1..])),
                    Some('~') => (Combinator::GeneralSibling, trim_css(&one[1..])),
                    _ => (Combinator::Descendant, one),
                };
                if rest.is_empty() {
                    return None;
                }
                inner.push(RelativeSelector {
                    combinator,
                    selector: parse_selector_inner(rest, true, false, depth + 1)?,
                });
            }
            if inner.is_empty() {
                return None;
            }
            // Specificity is the most specific argument selector;
            // :has itself and the anchor combinator add nothing.
            let max_spec = inner
                .iter()
                .map(|r| r.selector.specificity)
                .max()
                .unwrap_or((0, 0, 0));
            Some((PseudoClass::Has(inner), max_spec))
        }
        // Unknown pseudo-class: drop the selector honestly.
        _ => None,
    }
}

/// One parsed CSS declaration with its cascade priority.
/// `parse_declarations` drops the priority for the many
/// consumers that only need name/value pairs (keyframes,
/// `@font-face`, ...); the cascade and the CSSOM surface use
/// this full form so `!important` tiers order correctly
/// (author normal < inline normal < author important <
/// inline important).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declaration {
    pub name: String,
    pub value: String,
    pub important: bool,
}

impl Declaration {
    /// Serialize as `name: value` plus ` !important` when set
    /// (no trailing semicolon; callers join).
    pub fn to_css(&self) -> String {
        if self.important {
            format!("{}: {} !important", self.name, self.value)
        } else {
            format!("{}: {}", self.name, self.value)
        }
    }
}

pub fn parse_declarations(text: &str) -> Vec<(String, String)> {
    parse_declarations_full(text)
        .into_iter()
        .map(|d| (d.name, d.value))
        .collect()
}

pub fn parse_declarations_full(text: &str) -> Vec<Declaration> {
    // Inline styles carry comments too; style-block text was
    // already stripped, and stripping is idempotent (the
    // sentinel is not a comment start).
    let stripped = strip_css_comments(text);
    let text = stripped.as_str();
    // Split on ';' at paren/bracket/brace depth 0 outside
    // quotes and escapes, so url(data:font/woff;base64,...)
    // values and custom-property blocks survive intact. A bad
    // declaration drops alone; its neighbours survive.
    let mut decls: Vec<&str> = Vec::new();
    let mut depth = 0i32;
    let mut bracket_depth = 0i32;
    let mut brace_depth = 0i32;
    let mut quote: Option<char> = None;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                if ch == q || ch == '\n' {
                    quote = None;
                }
            }
            None => match ch {
                '\\' => {
                    i += escape_span(&text[i..]).unwrap_or(1);
                    continue;
                }
                '"' | '\'' => quote = Some(ch),
                '(' => depth += 1,
                ')' => depth -= 1,
                '[' => bracket_depth += 1,
                ']' => bracket_depth -= 1,
                // A custom property value may carry a `{...}`
                // block; semicolons inside it are value, not
                // declaration separators.
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                ';' if depth <= 0 && bracket_depth <= 0 && brace_depth <= 0 => {
                    decls.push(&text[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
        }
        i += ch.len_utf8();
    }
    decls.push(&text[start..]);
    decls
        .into_iter()
        .filter_map(|decl| {
            let (raw_name, raw_value) = decl.split_once(':')?;
            let raw_name = trim_css(raw_name);
            // The name must be one whole ident (escapes decode).
            // Custom property names are case-sensitive
            // (`--Brand` is not `--brand`); every other
            // property name is ASCII case-insensitive.
            let (decoded, rest) = read_css_ident(raw_name)?;
            if !trim_css(rest).is_empty() {
                return None;
            }
            let is_custom = decoded.starts_with("--");
            let name = if is_custom {
                decoded
            } else {
                decoded.to_ascii_lowercase()
            };
            let value = sentinel_to_space(trim_css(raw_value));
            let mut value = value.trim();
            // `!important` with any whitespace/comments between
            // the `!` and the keyword, any case, escapes in the
            // keyword allowed. A top-level `!` followed by
            // anything else invalidates an ordinary declaration
            // (a custom property value may carry it literally).
            let mut important = false;
            if let Some(bang) = top_level_bang(value) {
                let after = value[bang + 1..].trim();
                let is_important = read_css_ident(after).is_some_and(|(word, rest)| {
                    word.eq_ignore_ascii_case("important") && rest.trim().is_empty()
                });
                if is_important {
                    important = true;
                    value = value[..bang].trim_end();
                } else if !is_custom {
                    return None;
                }
            }
            // An empty custom property value (`--x:;`) is a
            // real value; an empty ordinary value is not.
            if value.is_empty() && !is_custom {
                None
            } else {
                Some(Declaration {
                    name,
                    value: value.to_string(),
                    important,
                })
            }
        })
        .take(MAX_DECLARATIONS)
        .collect()
}

/// Index of the first top-level `!` in a declaration value
/// (outside quotes, parens, brackets, braces, and escapes).
fn top_level_bang(value: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < value.len() {
        let ch = value[i..].chars().next().unwrap();
        match quote {
            Some(q) => {
                if ch == '\\' {
                    i += escape_span(&value[i..]).unwrap_or(1);
                    continue;
                }
                if ch == q || ch == '\n' {
                    quote = None;
                }
            }
            None => match ch {
                '\\' => {
                    i += escape_span(&value[i..]).unwrap_or(1);
                    continue;
                }
                '"' | '\'' => quote = Some(ch),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                '!' if depth <= 0 => return Some(i),
                _ => {}
            },
        }
        i += ch.len_utf8();
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Display {
    Block,
    Inline,
    /// Atomic inline-level block container: width/height and
    /// `overflow` apply (unlike a plain non-replaced inline
    /// box, where CSS makes all three inapplicable). Laid out
    /// as a block box, then placed in the line like a replaced
    /// element; see `collect_inline_element`.
    InlineBlock,
    Flex,
    Grid,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlexDirection {
    Row,
    RowReverse,
    Column,
    ColumnReverse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Justify {
    /// `normal`/`stretch`: for align-content, lines/tracks
    /// stretch to fill; for justify-content it behaves as Start
    /// in this subset (auto tracks are not stretched).
    Stretch,
    Start,
    Center,
    End,
    SpaceBetween,
    SpaceAround,
    SpaceEvenly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlignItems {
    Stretch,
    Start,
    Center,
    End,
}

/// One grid track sizing function (subset).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TrackSize {
    Px(f32),
    Pct(f32),
    Fr(f32),
    Auto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    Left,
    Center,
    Right,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    Static,
    Relative,
    Absolute,
    Fixed,
    Sticky,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatSide {
    None,
    Left,
    Right,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clear {
    None,
    Left,
    Right,
    Both,
}

/// A `top`/`right`/`bottom`/`left` offset. Percentages resolve
/// against the containing block (width for left/right, height
/// for top/bottom) at layout time. `Calc` is a mixed
/// length-percentage sum (`calc(50% - 10px)`): the two
/// components stay separate until the basis is known.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Offset {
    Px(f32),
    Pct(f32),
    Calc { px: f32, pct: f32 },
}

impl Offset {
    pub fn resolve(&self, basis: f32) -> f32 {
        match self {
            Offset::Px(px) => *px,
            Offset::Pct(pct) => basis * pct / 100.0,
            Offset::Calc { px, pct } => px + basis * pct / 100.0,
        }
    }
}

/// One `border-radius` component: a length, or a percentage
/// (horizontal radii resolve against the border-box width,
/// vertical against its height, per CSS Backgrounds 3).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum RadiusValue {
    #[default]
    Zero,
    Px(f32),
    Pct(f32),
}

impl RadiusValue {
    pub fn resolve(&self, basis: f32) -> f32 {
        match self {
            RadiusValue::Zero => 0.0,
            RadiusValue::Px(px) => *px,
            RadiusValue::Pct(pct) => basis * pct / 100.0,
        }
        .max(0.0)
    }
    fn is_zero(&self) -> bool {
        matches!(self, RadiusValue::Zero)
            || matches!(self, RadiusValue::Px(px) | RadiusValue::Pct(px) if *px <= 0.0)
    }
}

/// Computed `border-radius`: per-corner elliptical radii in
/// CSS corner order (top-left, top-right, bottom-right,
/// bottom-left), each `(horizontal, vertical)`. Not inherited.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct BorderRadius {
    pub corners: [(RadiusValue, RadiusValue); 4],
}

/// Resolved corner radii in px, same corner order: what paint
/// items and clips carry (already zoom-scaled there).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CornerRadii {
    pub corners: [(f32, f32); 4],
}

impl CornerRadii {
    pub const ZERO: CornerRadii = CornerRadii {
        corners: [(0.0, 0.0); 4],
    };
    pub fn is_zero(&self) -> bool {
        self.corners.iter().all(|&(rx, ry)| !(rx > 0.0 && ry > 0.0))
    }
    /// Radii shrunk by a uniform inset (border width, or
    /// border+padding for the content box): the inner curve.
    /// A corner whose radius does not exceed the inset
    /// becomes square, per spec.
    pub fn inset(&self, by: f32) -> CornerRadii {
        self.inset_xy(by, by)
    }
    pub fn inset_xy(&self, by_x: f32, by_y: f32) -> CornerRadii {
        let mut corners = [(0.0, 0.0); 4];
        for (out, &(rx, ry)) in corners.iter_mut().zip(&self.corners) {
            let (rx, ry) = ((rx - by_x).max(0.0), (ry - by_y).max(0.0));
            if rx > 0.0 && ry > 0.0 {
                *out = (rx, ry);
            }
        }
        CornerRadii { corners }
    }
    pub fn scaled(&self, k: f32) -> CornerRadii {
        let mut corners = [(0.0, 0.0); 4];
        for (out, &(rx, ry)) in corners.iter_mut().zip(&self.corners) {
            if rx > 0.0 && ry > 0.0 {
                *out = (rx * k, ry * k);
            }
        }
        CornerRadii { corners }
    }
    /// Point containment for a rounded rect at `(x, y, w, h)`
    /// with these radii: inside the rect and outside every
    /// corner cutout (ellipse equation per corner).
    pub fn contains(&self, x: f32, y: f32, w: f32, h: f32, px: f32, py: f32) -> bool {
        if px < x || px >= x + w || py < y || py >= y + h {
            return false;
        }
        let [tl, tr, br, bl] = self.corners;
        let cut = |rx: f32, ry: f32, cx: f32, cy: f32| {
            rx > 0.0 && ry > 0.0 && ((px - cx) / rx).powi(2) + ((py - cy) / ry).powi(2) > 1.0
        };
        !(px < x + tl.0 && py < y + tl.1 && cut(tl.0, tl.1, x + tl.0, y + tl.1)
            || px >= x + w - tr.0 && py < y + tr.1 && cut(tr.0, tr.1, x + w - tr.0, y + tr.1)
            || px >= x + w - br.0
                && py >= y + h - br.1
                && cut(br.0, br.1, x + w - br.0, y + h - br.1)
            || px < x + bl.0 && py >= y + h - bl.1 && cut(bl.0, bl.1, x + bl.0, y + h - bl.1))
    }
}

impl BorderRadius {
    pub fn is_zero(&self) -> bool {
        self.corners
            .iter()
            .all(|(rx, ry)| rx.is_zero() || ry.is_zero())
    }
    /// Resolve against a border box of `w` x `h`, applying
    /// the corner-overlap rule (CSS Backgrounds 3 section
    /// 4.5): when adjacent radii overflow a side, every
    /// radius scales by the smallest side ratio, so curves
    /// meet but never cross. A corner with either radius
    /// zero is square.
    pub fn resolve(&self, w: f32, h: f32) -> CornerRadii {
        let (w, h) = (w.max(0.0), h.max(0.0));
        let mut corners = [(0.0, 0.0); 4];
        for (out, (rx, ry)) in corners.iter_mut().zip(&self.corners) {
            let (rx, ry) = (rx.resolve(w), ry.resolve(h));
            if rx > 0.0 && ry > 0.0 {
                *out = (rx, ry);
            }
        }
        let [tl, tr, br, bl] = corners;
        let mut f = 1.0f32;
        for (side, sum) in [
            (w, tl.0 + tr.0),
            (h, tr.1 + br.1),
            (w, bl.0 + br.0),
            (h, tl.1 + bl.1),
        ] {
            if sum > side && sum > 0.0 {
                f = f.min(side / sum);
            }
        }
        if f < 1.0 {
            for corner in &mut corners {
                corner.0 *= f;
                corner.1 *= f;
            }
        }
        CornerRadii { corners }
    }
}

/// One axis of `overflow`. `Hidden`, `Auto` and `Scroll` are
/// the scrollable values: they clip descendants to the padding
/// box and establish a block formatting context. `Auto` shows
/// an overlay scrollbar only when content overflows the axis,
/// `Scroll` always shows one, and both translate descendants
/// by the caller-held scroll offset (see [`ScrollState`] /
/// [`ScrollBox`]). `Hidden` clips with no scrollbar and no
/// offset, exactly as before. `Clip` (`overflow: clip`) clips
/// without establishing a BFC and never scrolls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Overflow {
    #[default]
    Visible,
    Clip,
    Hidden,
    Auto,
    Scroll,
}

impl Overflow {
    /// `hidden|auto|scroll`: clips, establishes a BFC, and a
    /// `visible` partner axis computes to `auto` (CSS Overflow).
    pub fn is_scrollable(self) -> bool {
        matches!(self, Overflow::Hidden | Overflow::Auto | Overflow::Scroll)
    }
    /// `auto|scroll`: user-scrollable with a scrollbar.
    pub fn is_user_scrollable(self) -> bool {
        matches!(self, Overflow::Auto | Overflow::Scroll)
    }
}

/// Effective per-axis overflow (CSS Overflow 3 section 3):
/// when one axis is scrollable (`hidden|auto|scroll`), a
/// `visible` partner computes to `auto` and a `clip` partner
/// computes to `hidden`. `clip` + `visible` is the one
/// allowed mixed pair and stays one-axis clipping.
pub fn effective_overflow(x: Overflow, y: Overflow) -> (Overflow, Overflow) {
    let couple = |axis: Overflow, other: Overflow| {
        if other.is_scrollable() {
            match axis {
                Overflow::Visible => Overflow::Auto,
                Overflow::Clip => Overflow::Hidden,
                kept => kept,
            }
        } else {
            axis
        }
    };
    (couple(x, y), couple(y, x))
}

/// CSS Containment (`contain`): independent flags for size,
/// inline-size (CSS Contain 3), layout, style and paint
/// containment. `strict` is size+layout+style+paint, `content`
/// is layout+style+paint. Not inherited. Effects in this
/// engine: layout/paint establish an independent formatting
/// context (floats contained, box narrows beside floats), an
/// absolute+fixed positioning containing block, and a stacking
/// context; paint also clips descendants to the padding box
/// (overflow `visible` behaves as `clip`, scrollable overflow
/// values keep their scroll mechanism); size/inline-size size
/// the box as if empty (see `contain-intrinsic-size`); style
/// scopes counters/quotes, which this engine does not
/// implement yet, so it is parsed and stored but otherwise a
/// no-op. Labeled limits: layout containment's ink-overflow
/// rule (visible/clip overflow not contributing to ancestors'
/// scrollable overflow) is not modeled -- paint containment
/// clips, so only layout-only overflow can still extend a
/// scroll range; `content-visibility` is not parsed; margin
/// collapsing and baseline suppression have no engine
/// counterpart to suppress (margins never collapse here and
/// inline-block baselines are already bottom-edge). Any
/// active containment on `html` or `body` disables
/// body-to-viewport propagation (see
/// [`propagate_root_overflow`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Containment {
    pub size: bool,
    pub inline_size: bool,
    pub layout: bool,
    pub style: bool,
    pub paint: bool,
}

impl Containment {
    pub const NONE: Containment = Containment {
        size: false,
        inline_size: false,
        layout: false,
        style: false,
        paint: false,
    };

    /// Parse a `contain` value. `None` is an invalid
    /// declaration, which CSS drops whole (the previously
    /// cascaded value stands): unknown keywords, duplicates,
    /// `size` together with `inline-size`, and `none` /
    /// `strict` / `content` combined with anything are all
    /// invalid. `initial`/`unset` compute to `none` (the
    /// property is not inherited); `inherit`/`revert` are
    /// outside this engine's subset and reject like any other
    /// unsupported value.
    pub fn parse(value: &str) -> Option<Containment> {
        let tokens: Vec<String> = value
            .split_whitespace()
            .map(|t| t.to_ascii_lowercase())
            .collect();
        match tokens
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            [] => None,
            ["none"] | ["initial"] | ["unset"] => Some(Containment::NONE),
            ["strict"] => Some(Containment {
                size: true,
                inline_size: false,
                layout: true,
                style: true,
                paint: true,
            }),
            ["content"] => Some(Containment {
                size: false,
                inline_size: false,
                layout: true,
                style: true,
                paint: true,
            }),
            tokens => {
                let mut out = Containment::NONE;
                for token in tokens {
                    let slot = match *token {
                        "size" => &mut out.size,
                        "inline-size" => &mut out.inline_size,
                        "layout" => &mut out.layout,
                        "style" => &mut out.style,
                        "paint" => &mut out.paint,
                        _ => return None,
                    };
                    if *slot {
                        return None;
                    }
                    *slot = true;
                }
                if out.size && out.inline_size {
                    return None;
                }
                Some(out)
            }
        }
    }

    pub fn any(self) -> bool {
        self.size || self.inline_size || self.layout || self.style || self.paint
    }

    /// Containments that actually take effect on a box with
    /// this display type: size/layout/paint have no effect on
    /// a non-atomic inline-level box or a `display: none`
    /// element (CSS Contain 2 section 3); style containment
    /// still scopes counters/quotes there. Block-level layout
    /// paths in this engine only run for blockified boxes
    /// (block/flex/grid/float/abspos/inline-block), so they
    /// read the raw flags; this gate is for intrinsic sizing
    /// and root propagation, where the authored display type
    /// is what matters.
    pub fn active_for(self, display: Display) -> Containment {
        if matches!(display, Display::Inline | Display::None) {
            Containment {
                style: self.style,
                ..Containment::NONE
            }
        } else {
            self
        }
    }

    /// Layout or paint containment: independent formatting
    /// context, absolute+fixed containing block, stacking
    /// context.
    pub fn layout_or_paint(self) -> bool {
        self.layout || self.paint
    }
}

/// Which element's `overflow` propagated to the viewport
/// (CSS Overflow 3 section 3.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ViewportOverflowSource {
    /// No root/body element to propagate from (or the root is
    /// `display: none`): the viewport defaults to `auto`.
    #[default]
    None,
    /// The root (`html`, or the document element of a
    /// fragment) supplied the viewport values.
    Root,
    /// `html` was `visible` in both axes, so the first `body`
    /// child's values supplied the viewport instead.
    Body,
}

/// Result of root overflow propagation: the viewport's used
/// per-axis values plus each element's used values (the
/// element propagated from computes to `visible` in both
/// axes; the other keeps its own values and clips/scrolls as
/// an ordinary box).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootOverflow {
    pub viewport_x: Overflow,
    pub viewport_y: Overflow,
    pub source: ViewportOverflowSource,
    pub root_used: (Overflow, Overflow),
    pub body_used: (Overflow, Overflow),
    /// Active containment on `html` or `body` disabled
    /// body-to-viewport propagation (overflow, background,
    /// writing-mode/direction): the viewport took the root's
    /// values even when the root was `visible` in both axes,
    /// and the body keeps its own values as an ordinary box.
    pub body_propagation_disabled: bool,
}

/// CSS Overflow 3 section 3.3 viewport propagation, as a pure
/// function over the root and body computed values. `None`
/// means the element is absent or `display: none` (a
/// `display: none` body never propagates; the caller passes
/// `root: None` for a `display: none` root and must then not
/// propagate the body either -- see `layout_document_*`).
/// Rules: the root's values apply to the viewport, except
/// that an `html` root `visible` in both axes defers to its
/// `body` child. On the viewport `visible` is interpreted as
/// `auto` and `clip` as `hidden`, then the axis-coupling
/// rule in [`effective_overflow`] applies.
/// `body_propagation_disabled` is the CSS Containment rule:
/// any active containment on either `html` or `body`
/// disables propagation from the body to the viewport (and
/// the canvas background / initial containing block), so a
/// `visible` root no longer defers to the body -- the
/// viewport takes the root's values and the body keeps its
/// own as an ordinary box. Propagation of the root's own
/// values is unaffected, including when a fragment's body
/// is itself the document element (`root: None`).
pub fn propagate_root_overflow(
    root: Option<(Overflow, Overflow)>,
    body: Option<(Overflow, Overflow)>,
    body_propagation_disabled: bool,
) -> RootOverflow {
    let visible = (Overflow::Visible, Overflow::Visible);
    let to_viewport = |(x, y): (Overflow, Overflow)| {
        let map = |axis: Overflow| match axis {
            Overflow::Visible => Overflow::Auto,
            Overflow::Clip => Overflow::Hidden,
            kept => kept,
        };
        effective_overflow(map(x), map(y))
    };
    match (root, body) {
        (Some(root_values), Some(body_values))
            if root_values == visible && !body_propagation_disabled =>
        {
            let (viewport_x, viewport_y) = to_viewport(body_values);
            RootOverflow {
                viewport_x,
                viewport_y,
                source: ViewportOverflowSource::Body,
                root_used: root_values,
                body_used: visible,
                body_propagation_disabled: false,
            }
        }
        (Some(root_values), body_values) => {
            let (viewport_x, viewport_y) = to_viewport(root_values);
            RootOverflow {
                viewport_x,
                viewport_y,
                source: ViewportOverflowSource::Root,
                root_used: visible,
                body_used: body_values.unwrap_or(visible),
                body_propagation_disabled: body_propagation_disabled && body_values.is_some(),
            }
        }
        (None, Some(body_values)) => {
            // Fragment whose document element is the body
            // itself: it is the root element, so it propagates
            // as the root.
            let (viewport_x, viewport_y) = to_viewport(body_values);
            RootOverflow {
                viewport_x,
                viewport_y,
                source: ViewportOverflowSource::Root,
                root_used: visible,
                body_used: visible,
                body_propagation_disabled: false,
            }
        }
        (None, None) => RootOverflow {
            viewport_x: Overflow::Auto,
            viewport_y: Overflow::Auto,
            source: ViewportOverflowSource::None,
            root_used: visible,
            body_used: visible,
            body_propagation_disabled: false,
        },
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TextTransform {
    #[default]
    None,
    Uppercase,
    Lowercase,
    Capitalize,
}

impl TextTransform {
    pub fn apply(&self, word: &str) -> String {
        match self {
            TextTransform::None => word.to_string(),
            TextTransform::Uppercase => word.to_uppercase(),
            TextTransform::Lowercase => word.to_lowercase(),
            TextTransform::Capitalize => {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                    None => String::new(),
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct ComputedStyle {
    pub color: CssColor,
    /// Accumulated group opacity (own `opacity` multiplied
    /// into the inherited accumulation at computed time).
    /// Applies to text/background/border alpha; images and
    /// form controls are not faded (labeled limit).
    pub opacity: f32,
    pub text_transform: TextTransform,
    /// Raw `content` value for ::before/::after.
    pub content: Option<String>,
    pub background: Option<CssColor>,
    pub font_size: f32,
    /// `font-family` stack (inherited); empty = default UI font.
    pub font_family: Vec<String>,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub align: Align,
    pub display: Display,
    /// top, right, bottom, left (px, pre-zoom)
    pub margin: [f32; 4],
    pub margin_auto_lr: bool,
    pub padding: [f32; 4],
    pub width: Option<f32>,
    pub width_pct: Option<f32>,
    pub max_width: Option<f32>,
    pub height: Option<f32>,
    pub height_pct: Option<f32>,
    pub min_width: Option<f32>,
    pub min_height: Option<f32>,
    // Flex container / item properties (subset).
    pub flex_direction: FlexDirection,
    pub flex_wrap: bool,
    pub justify: Justify,
    /// Cross-axis line/track distribution (flex wrap lines,
    /// grid rows). Distinct from `justify` (main axis); mapping
    /// align-content onto justify was a bug.
    pub align_content: Justify,
    pub align_items: AlignItems,
    pub align_self: Option<AlignItems>,
    /// Grid inline-axis item alignment (ignored by flex).
    pub justify_items: AlignItems,
    pub justify_self: Option<AlignItems>,
    pub gap_row: f32,
    pub gap_col: f32,
    pub flex_grow: f32,
    pub flex_shrink: f32,
    pub flex_basis: Option<f32>,
    pub flex_basis_pct: Option<f32>,
    pub order: i32,
    // Grid container / item properties (subset).
    pub grid_cols: Vec<TrackSize>,
    pub grid_rows: Vec<TrackSize>,
    pub grid_col_span: usize,
    pub grid_row_span: usize,
    /// Explicit grid lines (1-based; negative counts from the
    /// explicit grid's end). None = auto placement.
    pub grid_col_start: Option<i32>,
    pub grid_col_end: Option<i32>,
    pub grid_row_start: Option<i32>,
    pub grid_row_end: Option<i32>,
    /// `grid-area: <name>` / `grid-template-areas` on container.
    pub grid_area: Option<String>,
    pub grid_areas: Vec<Vec<String>>,
    pub grid_auto_flow_column: bool,
    pub grid_auto_flow_dense: bool,
    // Positioning / floats (subset; see layout_children).
    pub position: Position,
    pub float: FloatSide,
    pub clear: Clear,
    /// top, right, bottom, left.
    pub offsets: [Option<Offset>; 4],
    pub z_index: Option<i32>,
    /// Per-axis `overflow` (see [`Overflow`]). Descendants
    /// paint clipped to this box's padding box on each
    /// non-visible axis; a visible axis paired with a
    /// scrollable one computes to `auto` per CSS, so it
    /// clips too, while `clip` + `visible` clips one axis.
    pub overflow_x: Overflow,
    pub overflow_y: Overflow,
    /// Either axis is scrollable (`hidden|auto|scroll`):
    /// establishes a block formatting context (contains
    /// floats, narrows beside them). Kept in sync with
    /// `overflow_x`/`overflow_y` by the declaration parser.
    pub overflow_bfc: bool,
    /// `contain` (see [`Containment`]); not inherited.
    pub contain: Containment,
    /// `contain-intrinsic-width`/`-height` placeholder sizes
    /// used when size/inline-size containment would otherwise
    /// size the box as empty. `auto <length>` (remembered
    /// size) reads as the length; there is no remembered-size
    /// store yet.
    pub contain_intrinsic_w: Option<f32>,
    pub contain_intrinsic_h: Option<f32>,
    pub line_height: f32,
    pub border_width: f32,
    pub border_color: Option<CssColor>,
    /// `border-radius` (not inherited): rounds the
    /// background/border painting and, with non-visible
    /// overflow, the descendant clip shape.
    pub border_radius: BorderRadius,
    pub monospace: bool,
    /// CSS custom properties in scope for this element
    /// (inherited, then this element's cascade), already
    /// `var()`-substituted at computed-value time. `None` is
    /// the guaranteed-invalid value (`initial`, a reference
    /// cycle, or an unresolvable reference with no fallback):
    /// `var(--name, fallback)` uses the fallback and a bare
    /// `var(--name)` makes its declaration invalid at
    /// computed-value time. Names keep their authored case.
    pub custom_properties: Vec<(String, Option<String>)>,
    /// Parsed `animation` specs (not inherited; empty = the
    /// initial `none`). Model + sampler in `crate::css_anim`;
    /// the paint-loop clock driving them is
    /// `crate::anim_clock` (Leap-21).
    pub animations: Vec<crate::css_anim::AnimationSpec>,
    /// Parsed `transition` specs (not inherited).
    pub transitions: Vec<crate::css_anim::TransitionSpec>,
    /// `visibility: hidden|collapse` (inherited). Layout maps
    /// it to `display: none` (labeled subset: no box is kept,
    /// so a child cannot re-show itself); the flag is kept so
    /// computed-style reads report the authored value instead
    /// of claiming `visible`.
    pub visibility_hidden: bool,
    /// Authored `display` before `visibility: hidden` forced
    /// the layout display to none, so computed-style reads
    /// report the authored display (browsers keep the box).
    pub display_before_visibility: Option<Display>,
}

impl ComputedStyle {
    /// Specified width resolved against the containing-block
    /// width, when `width` was given. The px and percentage
    /// components are both present for a mixed sum
    /// (`width: calc(100% - 240px)`); a plain length sets only
    /// `width`, a plain percentage only `width_pct`, as before.
    pub fn used_width(&self, basis: f32) -> Option<f32> {
        match (self.width, self.width_pct) {
            // A calc() sum can resolve below zero
            // (`calc(10% - 500px)`); the used width clamps at
            // zero, per the property's range. A plain negative
            // length keeps its pre-calc behavior.
            (Some(px), Some(pct)) => Some((px + basis * pct / 100.0).max(0.0)),
            (Some(px), None) => Some(px),
            (None, Some(pct)) => Some((basis * pct / 100.0).max(0.0)),
            (None, None) => None,
        }
    }

    /// Specified `flex-basis` resolved against the flex
    /// container's inner main size; same component split as
    /// [`ComputedStyle::used_width`].
    pub fn used_flex_basis(&self, basis: f32) -> Option<f32> {
        match (self.flex_basis, self.flex_basis_pct) {
            (Some(px), Some(pct)) => Some((px + basis * pct / 100.0).max(0.0)),
            (Some(px), None) => Some(px),
            (None, Some(pct)) => Some((basis * pct / 100.0).max(0.0)),
            (None, None) => None,
        }
    }
}

/// Store a parsed length-percentage into a `(px, pct)` field
/// pair: a plain percentage leaves the px field `None` (the
/// pre-calc representation layout already understood), a mixed
/// `calc()` sum sets both.
fn store_length_pct(
    px_field: &mut Option<f32>,
    pct_field: &mut Option<f32>,
    value: Option<(f32, f32)>,
) {
    match value {
        Some((px, pct)) => {
            *px_field = (pct == 0.0 || px != 0.0).then_some(px);
            *pct_field = (pct != 0.0).then_some(pct);
        }
        None => {
            *px_field = None;
            *pct_field = None;
        }
    }
}

impl Default for ComputedStyle {
    fn default() -> Self {
        ComputedStyle {
            color: CssColor::BLACK,
            opacity: 1.0,
            text_transform: TextTransform::None,
            content: None,
            background: None,
            font_size: 16.0,
            font_family: Vec::new(),
            bold: false,
            italic: false,
            underline: false,
            align: Align::Left,
            display: Display::Inline,
            margin: [0.0; 4],
            margin_auto_lr: false,
            padding: [0.0; 4],
            width: None,
            width_pct: None,
            max_width: None,
            height: None,
            height_pct: None,
            min_width: None,
            min_height: None,
            flex_direction: FlexDirection::Row,
            flex_wrap: false,
            justify: Justify::Start,
            align_content: Justify::Stretch,
            align_items: AlignItems::Stretch,
            align_self: None,
            justify_items: AlignItems::Stretch,
            justify_self: None,
            gap_row: 0.0,
            gap_col: 0.0,
            flex_grow: 0.0,
            flex_shrink: 1.0,
            flex_basis: None,
            flex_basis_pct: None,
            order: 0,
            grid_cols: Vec::new(),
            grid_rows: Vec::new(),
            grid_col_span: 1,
            grid_row_span: 1,
            grid_col_start: None,
            grid_col_end: None,
            grid_row_start: None,
            grid_row_end: None,
            grid_area: None,
            grid_areas: Vec::new(),
            grid_auto_flow_column: false,
            grid_auto_flow_dense: false,
            position: Position::Static,
            float: FloatSide::None,
            clear: Clear::None,
            offsets: [None; 4],
            z_index: None,
            overflow_x: Overflow::Visible,
            overflow_y: Overflow::Visible,
            overflow_bfc: false,
            contain: Containment::NONE,
            contain_intrinsic_w: None,
            contain_intrinsic_h: None,
            line_height: 1.35,
            border_width: 0.0,
            border_color: None,
            border_radius: BorderRadius::default(),
            monospace: false,
            custom_properties: Vec::new(),
            animations: Vec::new(),
            transitions: Vec::new(),
            visibility_hidden: false,
            display_before_visibility: None,
        }
    }
}

impl ComputedStyle {
    /// Containment in effect for the authored display type
    /// (see [`Containment::active_for`]).
    pub fn active_contain(&self) -> Containment {
        self.contain.active_for(self.display)
    }
}

const BLOCK_TAGS: [&str; 38] = [
    "html",
    "body",
    "div",
    "section",
    "article",
    "main",
    "header",
    "footer",
    "nav",
    "aside",
    "p",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "ul",
    "ol",
    "li",
    "dl",
    "dt",
    "dd",
    "table",
    "thead",
    "tbody",
    "tfoot",
    "tr",
    "blockquote",
    "pre",
    "form",
    "fieldset",
    "figure",
    "figcaption",
    "address",
    "details",
    "summary",
    "hr",
];
const NONE_TAGS: [&str; 12] = [
    "head", "title", "meta", "link", "script", "style", "noscript", "template", "base", "source",
    "track", "param",
];

fn ua_style(el: &Element, parent: &ComputedStyle) -> ComputedStyle {
    let mut s = ComputedStyle {
        color: parent.color,
        opacity: parent.opacity,
        text_transform: parent.text_transform,
        font_size: parent.font_size,
        font_family: parent.font_family.clone(),
        bold: parent.bold,
        italic: parent.italic,
        align: parent.align,
        line_height: parent.line_height,
        monospace: parent.monospace,
        custom_properties: parent.custom_properties.clone(),
        visibility_hidden: parent.visibility_hidden,
        ..ComputedStyle::default()
    };
    let tag = el.tag.as_str();
    if NONE_TAGS.contains(&tag) || el.attr("hidden").is_some() {
        s.display = Display::None;
        return s;
    }
    if BLOCK_TAGS.contains(&tag) {
        s.display = Display::Block;
    }
    match tag {
        "body" => s.margin = [8.0; 4],
        "h1" => {
            s.font_size = 32.0;
            s.bold = true;
            s.margin = [18.0, 0.0, 12.0, 0.0];
        }
        "h2" => {
            s.font_size = 25.0;
            s.bold = true;
            s.margin = [16.0, 0.0, 10.0, 0.0];
        }
        "h3" => {
            s.font_size = 20.0;
            s.bold = true;
            s.margin = [14.0, 0.0, 8.0, 0.0];
        }
        "h4" | "h5" | "h6" => {
            s.font_size = 16.0;
            s.bold = true;
            s.margin = [12.0, 0.0, 6.0, 0.0];
        }
        "p" => s.margin = [0.0, 0.0, 12.0, 0.0],
        "ul" | "ol" => {
            s.margin = [0.0, 0.0, 12.0, 0.0];
            s.padding = [0.0, 0.0, 0.0, 28.0];
        }
        "li" => s.margin = [0.0, 0.0, 4.0, 0.0],
        "blockquote" => {
            s.margin = [8.0, 24.0, 12.0, 24.0];
            s.italic = true;
        }
        "pre" => {
            s.monospace = true;
            s.font_size = 13.5;
            s.margin = [0.0, 0.0, 12.0, 0.0];
            s.padding = [10.0; 4];
            s.background = Some(CssColor::rgb(0xf2, 0xf2, 0xf2));
        }
        "code" | "kbd" | "samp" => {
            s.monospace = true;
            s.font_size = (parent.font_size * 0.92).max(11.0);
        }
        "b" | "strong" => s.bold = true,
        "i" | "em" | "cite" => s.italic = true,
        "u" | "ins" => s.underline = true,
        "a" => {
            s.color = CssColor::rgb(0x0b, 0x53, 0x94);
            s.underline = true;
        }
        "small" => s.font_size = (parent.font_size * 0.85).max(10.0),
        "td" => s.padding = [5.0, 8.0, 5.0, 8.0],
        "th" => {
            s.bold = true;
            s.padding = [5.0, 8.0, 5.0, 8.0];
        }
        "hr" => s.margin = [14.0, 0.0, 14.0, 0.0],
        "figure" => s.margin = [8.0, 0.0, 12.0, 0.0],
        _ => {}
    }
    // Presentational attributes (pre-CSS pages).
    if let Some(bg) = el.attr("bgcolor").and_then(CssColor::parse) {
        s.background = Some(bg);
    }
    if tag == "font" {
        if let Some(c) = el.attr("color").and_then(CssColor::parse) {
            s.color = c;
        }
    }
    if let Some(align) = el.attr("align") {
        s.align = parse_align(align).unwrap_or(s.align);
        // Legacy presentational float: <img align="left">.
        if matches!(tag, "img" | "table") {
            s.float = match align.trim().to_ascii_lowercase().as_str() {
                "left" => FloatSide::Left,
                "right" => FloatSide::Right,
                _ => s.float,
            };
        }
    }
    if let Some(clear) = el.attr("clear") {
        // Legacy <br clear="all|left|right">.
        s.clear = match clear.trim().to_ascii_lowercase().as_str() {
            "left" => Clear::Left,
            "right" => Clear::Right,
            "all" | "both" => Clear::Both,
            _ => s.clear,
        };
    }
    s
}

fn parse_offset(v: &str, font_size: f32) -> Option<Offset> {
    let t = v.trim().to_ascii_lowercase();
    if t == "auto" {
        return None;
    }
    let (px, pct) = parse_length_pct(&t, font_size)?;
    Some(if pct == 0.0 {
        Offset::Px(px.clamp(-4000.0, 4000.0))
    } else if px == 0.0 {
        Offset::Pct(pct.clamp(-400.0, 400.0))
    } else {
        Offset::Calc {
            px: px.clamp(-4000.0, 4000.0),
            pct: pct.clamp(-400.0, 400.0),
        }
    })
}

fn parse_align(v: &str) -> Option<Align> {
    match v.trim().to_ascii_lowercase().as_str() {
        "center" => Some(Align::Center),
        "right" | "end" => Some(Align::Right),
        "left" | "start" | "justify" => Some(Align::Left),
        _ => None,
    }
}

/// Split a declaration value into top-level whitespace-separated
/// tokens, keeping parenthesised functions (`calc(1px + 2px)`)
/// and quoted strings whole. Shorthand parsers use this instead
/// of `split_whitespace`, which would shred a `calc()` sum.
fn split_value_tokens(v: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut start: Option<usize> = None;
    for (i, c) in v.char_indices() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    start.get_or_insert(i);
                }
                '(' => {
                    depth += 1;
                    start.get_or_insert(i);
                }
                ')' => depth = (depth - 1).max(0),
                c if c.is_whitespace() && depth == 0 => {
                    if let Some(s) = start.take() {
                        out.push(&v[s..i]);
                    }
                }
                _ => {
                    start.get_or_insert(i);
                }
            },
        }
    }
    if let Some(s) = start {
        out.push(&v[s..]);
    }
    out
}

/// One evaluated `calc()`-family value (CSS Values 4 math
/// functions). A length-percentage sum stays as separate px
/// and percentage components (`calc(100% - 240px)` is
/// `{ px: -240.0, pct: 100.0 }`) until a caller that knows the
/// percentage basis resolves it; that linearity is exactly
/// what `calc()` addition/subtraction and scaling by a number
/// preserve.
#[derive(Clone, Copy, Debug, PartialEq)]
enum CalcValue {
    Number(f32),
    LengthPct { px: f32, pct: f32 },
}

impl CalcValue {
    fn is_finite(self) -> bool {
        match self {
            CalcValue::Number(n) => n.is_finite(),
            CalcValue::LengthPct { px, pct } => px.is_finite() && pct.is_finite(),
        }
    }

    fn add(self, rhs: CalcValue, sign: f32) -> Option<CalcValue> {
        // Adding a number to a length-percentage is a type
        // error in CSS (`calc(1px + 2)` is invalid), never a
        // coercion.
        let out = match (self, rhs) {
            (CalcValue::Number(a), CalcValue::Number(b)) => CalcValue::Number(a + sign * b),
            (CalcValue::LengthPct { px: a, pct: ap }, CalcValue::LengthPct { px: b, pct: bp }) => {
                CalcValue::LengthPct {
                    px: a + sign * b,
                    pct: ap + sign * bp,
                }
            }
            _ => return None,
        };
        out.is_finite().then_some(out)
    }

    fn scale(self, factor: f32) -> Option<CalcValue> {
        let out = match self {
            CalcValue::Number(n) => CalcValue::Number(n * factor),
            CalcValue::LengthPct { px, pct } => CalcValue::LengthPct {
                px: px * factor,
                pct: pct * factor,
            },
        };
        out.is_finite().then_some(out)
    }
}

/// Bounded evaluator for declaration-level `calc()` / `min()` /
/// `max()` / `clamp()`. Type rules follow CSS Values 4: `+`/`-`
/// need matching types and whitespace on both sides (so
/// `calc(100%-20px)` stays invalid, as in browsers), `*` needs
/// a number on one side, `/` a non-zero number divisor, and
/// `min`/`max`/`clamp` arguments must share a type. Units:
/// px, em (the passed font size), rem (16px root, as elsewhere
/// in this engine), pt/pc/in/cm/mm/q anchored at 96px per inch,
/// vw at the engine's existing 1200px-viewport approximation,
/// and `%` as the percentage component. Viewport-height and
/// font-metric units (vh/vmin/vmax/ch/ex) have no basis in
/// `parse_length`'s callers and are invalid here rather than
/// approximated; media queries keep their own evaluator, which
/// knows the real viewport.
struct CalcParser {
    chars: Vec<char>,
    pos: usize,
    font_size: f32,
    depth: usize,
}

impl CalcParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    /// Skip whitespace; reports whether any was present (the
    /// `+`/`-` whitespace rule needs to know).
    fn skip_ws(&mut self) -> bool {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_whitespace()) {
            self.pos += 1;
        }
        self.pos > start
    }

    fn parse_sum(&mut self) -> Option<CalcValue> {
        let mut lhs = self.parse_term()?;
        loop {
            let save = self.pos;
            let ws_before = self.skip_ws();
            let sign = match self.peek() {
                Some('+') => 1.0,
                Some('-') => -1.0,
                _ => {
                    self.pos = save;
                    break;
                }
            };
            self.pos += 1;
            let ws_after = self.skip_ws();
            if !ws_before || !ws_after {
                return None;
            }
            let rhs = self.parse_term()?;
            lhs = lhs.add(rhs, sign)?;
        }
        Some(lhs)
    }

    fn parse_term(&mut self) -> Option<CalcValue> {
        let mut lhs = self.parse_factor()?;
        loop {
            let save = self.pos;
            self.skip_ws();
            match self.peek() {
                Some('*') => {
                    self.pos += 1;
                    let rhs = self.parse_factor()?;
                    lhs = match (lhs, rhs) {
                        (CalcValue::Number(n), other) => other.scale(n)?,
                        (other, CalcValue::Number(n)) => other.scale(n)?,
                        // Two lengths (or a length and a
                        // percentage) cannot multiply.
                        _ => return None,
                    };
                }
                Some('/') => {
                    self.pos += 1;
                    let rhs = self.parse_factor()?;
                    let CalcValue::Number(divisor) = rhs else {
                        return None;
                    };
                    if divisor == 0.0 {
                        return None;
                    }
                    lhs = lhs.scale(1.0 / divisor)?;
                }
                _ => {
                    self.pos = save;
                    break;
                }
            }
        }
        Some(lhs)
    }

    fn parse_factor(&mut self) -> Option<CalcValue> {
        self.depth += 1;
        if self.depth > 32 {
            return None;
        }
        let out = self.parse_factor_inner();
        self.depth -= 1;
        out
    }

    fn parse_factor_inner(&mut self) -> Option<CalcValue> {
        self.skip_ws();
        match self.peek()? {
            '(' => {
                self.pos += 1;
                let value = self.parse_sum()?;
                self.skip_ws();
                if self.peek() != Some(')') {
                    return None;
                }
                self.pos += 1;
                Some(value)
            }
            '-' => {
                self.pos += 1;
                self.parse_factor()?.scale(-1.0)
            }
            '+' => {
                self.pos += 1;
                self.parse_factor()
            }
            c if c.is_ascii_alphabetic() => {
                let start = self.pos;
                while self
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-')
                {
                    self.pos += 1;
                }
                let name: String = self.chars[start..self.pos].iter().collect();
                // A function token has no space before `(`:
                // `calc (1px)` is not a calc.
                if self.peek() != Some('(') {
                    return None;
                }
                self.pos += 1;
                let mut args = vec![self.parse_sum()?];
                loop {
                    self.skip_ws();
                    if self.peek() == Some(',') {
                        self.pos += 1;
                        args.push(self.parse_sum()?);
                        if args.len() > 16 {
                            return None;
                        }
                    } else {
                        break;
                    }
                }
                self.skip_ws();
                if self.peek() != Some(')') {
                    return None;
                }
                self.pos += 1;
                match name.as_str() {
                    "calc" if args.len() == 1 => Some(args[0]),
                    "min" | "max" => pick_min_max(&args, name == "min"),
                    "clamp" if args.len() == 3 => {
                        // clamp(MIN, VAL, MAX) =
                        // max(MIN, min(VAL, MAX)).
                        let capped = pick_min_max(&args[1..3], true)?;
                        pick_min_max(&[args[0], capped], false)
                    }
                    _ => None,
                }
            }
            _ => self.parse_number_unit(),
        }
    }

    fn parse_number_unit(&mut self) -> Option<CalcValue> {
        let start = self.pos;
        let mut seen_digit = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || c == '.' {
                seen_digit |= c.is_ascii_digit();
                self.pos += 1;
            } else if (c == 'e' || c == 'E')
                && self.pos > start
                && self.chars[self.pos - 1].is_ascii_digit()
            {
                // Exponent, only when digits follow the optional
                // sign (so `1em` stays a unit).
                let mut look = self.pos + 1;
                if matches!(self.chars.get(look), Some('+' | '-')) {
                    look += 1;
                }
                if self.chars.get(look).is_some_and(|c| c.is_ascii_digit()) {
                    self.pos = look;
                    while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        self.pos += 1;
                    }
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if !seen_digit {
            return None;
        }
        let number: String = self.chars[start..self.pos].iter().collect();
        let amount: f32 = number.parse().ok()?;
        if !amount.is_finite() {
            return None;
        }
        let unit_start = self.pos;
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '%')
        {
            self.pos += 1;
        }
        let unit: String = self.chars[unit_start..self.pos].iter().collect();
        let value = match unit.as_str() {
            "" => CalcValue::Number(amount),
            "%" => CalcValue::LengthPct {
                px: 0.0,
                pct: amount,
            },
            _ => {
                let scale = match unit.as_str() {
                    "px" => 1.0,
                    "em" => self.font_size,
                    "rem" => 16.0,
                    "pt" => 96.0 / 72.0,
                    "pc" => 16.0,
                    "in" => 96.0,
                    "cm" => 96.0 / 2.54,
                    "mm" => 96.0 / 25.4,
                    "q" => 96.0 / 101.6,
                    // Existing engine approximation: a 1200px
                    // viewport (see parse_length history).
                    "vw" => 12.0,
                    _ => return None,
                };
                CalcValue::LengthPct {
                    px: amount * scale,
                    pct: 0.0,
                }
            }
        };
        value.is_finite().then_some(value)
    }
}

/// `min()`/`max()` over same-typed arguments. Length-percentage
/// arguments only reduce to one linear sum when the ordering
/// does not depend on the unknown percentage basis: all
/// percentage components equal (order by px), or all px
/// components equal (order by percentage, for the non-negative
/// bases layout uses). `min(50%, 200px)` therefore does not
/// reduce here and the declaration is dropped, rather than
/// guessing a basis; `clamp(200px, 50%, 600px)` likewise.
fn pick_min_max(args: &[CalcValue], want_min: bool) -> Option<CalcValue> {
    if args.iter().all(|a| matches!(a, CalcValue::Number(_))) {
        let mut best = match args[0] {
            CalcValue::Number(n) => n,
            _ => unreachable!(),
        };
        for arg in &args[1..] {
            if let CalcValue::Number(n) = arg {
                best = if want_min { best.min(*n) } else { best.max(*n) };
            }
        }
        return Some(CalcValue::Number(best));
    }
    let mut parts: Vec<(f32, f32)> = Vec::with_capacity(args.len());
    for arg in args {
        match arg {
            CalcValue::LengthPct { px, pct } => parts.push((*px, *pct)),
            CalcValue::Number(_) => return None,
        }
    }
    let same_pct = parts.iter().all(|p| p.1 == parts[0].1);
    let same_px = parts.iter().all(|p| p.0 == parts[0].0);
    if !same_pct && !same_px {
        return None;
    }
    let key = |p: &(f32, f32)| if same_pct { p.0 } else { p.1 };
    let mut best = parts[0];
    for part in &parts[1..] {
        if (want_min && key(part) < key(&best)) || (!want_min && key(part) > key(&best)) {
            best = *part;
        }
    }
    Some(CalcValue::LengthPct {
        px: best.0,
        pct: best.1,
    })
}

/// Evaluate a whole declaration value that is a `calc()` /
/// `min()` / `max()` / `clamp()` function. Anything else
/// (including trailing tokens after the closing paren) is
/// `None`.
fn eval_calc(v: &str, font_size: f32) -> Option<CalcValue> {
    let t = v.trim().to_ascii_lowercase();
    if !["calc(", "min(", "max(", "clamp("]
        .iter()
        .any(|f| t.starts_with(f))
    {
        return None;
    }
    let mut parser = CalcParser {
        chars: t.chars().collect(),
        pos: 0,
        font_size,
        depth: 0,
    };
    let value = parser.parse_factor()?;
    parser.skip_ws();
    (parser.pos == parser.chars.len()).then_some(value)
}

/// CSS length-percentage to `(px, pct)` components: a plain
/// length, a plain percentage, or a `calc()`-family sum mixing
/// the two. Callers with a percentage basis (width, offsets,
/// flex-basis) resolve `px + basis * pct / 100` at layout;
/// callers without one use [`parse_length`], which rejects a
/// non-zero percentage component instead of inventing a basis.
fn parse_length_pct(v: &str, font_size: f32) -> Option<(f32, f32)> {
    let t = v.trim().to_ascii_lowercase();
    if t.contains('(') {
        return match eval_calc(&t, font_size)? {
            CalcValue::LengthPct { px, pct } => Some((px, pct)),
            // calc(10) is a <number>, not a length.
            CalcValue::Number(_) => None,
        };
    }
    if let Some(pct) = t.strip_suffix('%') {
        let pct: f32 = pct.parse().ok()?;
        return pct.is_finite().then_some((0.0, pct));
    }
    // Plain length. `em` is relative to the passed font size,
    // `rem` to the 16px root (approx, as before); a unitless
    // value is accepted as px for legacy pages, as before.
    if t == "0" {
        return Some((0.0, 0.0));
    }
    for (suffix, factor) in [
        ("px", 1.0),
        ("pt", 96.0 / 72.0),
        ("rem", 16.0),
        ("em", font_size),
        ("vw", 12.0),
        ("pc", 16.0),
        ("in", 96.0),
        ("cm", 96.0 / 2.54),
        ("mm", 96.0 / 25.4),
        ("q", 96.0 / 101.6),
    ] {
        if let Some(num) = t.strip_suffix(suffix) {
            let px = num.trim().parse::<f32>().ok()? * factor;
            return px.is_finite().then_some((px, 0.0));
        }
    }
    let px: f32 = t.parse().ok()?;
    px.is_finite().then_some((px, 0.0))
}

/// CSS length to px, for properties with no percentage basis
/// in this engine (margin/padding/gap/border/font-size...).
/// A `calc()` whose percentage component cancels out
/// (`calc(50% - 50% + 10px)`) still resolves; one that does
/// not is invalid here, never approximated.
fn parse_length(v: &str, font_size: f32) -> Option<f32> {
    let (px, pct) = parse_length_pct(v, font_size)?;
    (pct == 0.0).then_some(px)
}

/// One `border-radius` component token: a non-negative
/// length or percentage, including a `calc()` that reduces to
/// one or the other. A mixed sum (`calc(50% - 4px)`) cannot be
/// stored as a single radius component and rejects the whole
/// declaration, as a negative radius does in CSS.
fn parse_radius_value(token: &str, font_size: f32) -> Option<RadiusValue> {
    let (px, pct) = parse_length_pct(token, font_size)?;
    if px < 0.0 || pct < 0.0 || (px != 0.0 && pct != 0.0) {
        return None;
    }
    Some(if pct != 0.0 {
        RadiusValue::Pct(pct.min(1000.0))
    } else if px == 0.0 {
        RadiusValue::Zero
    } else {
        RadiusValue::Px(px.min(10000.0))
    })
}

/// Expand 1-4 radius values to corner order (TL, TR, BR, BL)
/// per the shorthand rules: 2 values pair TL/BR and TR/BL,
/// 3 values pair TR/BL.
fn expand_radius_values(values: &[RadiusValue]) -> Option<[RadiusValue; 4]> {
    Some(match values {
        [a] => [*a; 4],
        [a, b] => [*a, *b, *a, *b],
        [a, b, c] => [*a, *b, *c, *b],
        [a, b, c, d] => [*a, *b, *c, *d],
        _ => return None,
    })
}

/// Parse the `border-radius` shorthand:
/// `<length-percentage>{1,4} [ / <length-percentage>{1,4} ]?`
/// (horizontal radii, then vertical after the slash; without
/// a slash vertical equals horizontal). The slash may hug
/// its neighbors (`10px/20px`). Any invalid token rejects
/// the declaration whole, leaving earlier values in place.
fn parse_border_radius(v: &str, font_size: f32) -> Option<BorderRadius> {
    // The separating slash is at paren depth 0; a slash inside
    // `calc(20px / 2)` is division, not the separator.
    let mut depth = 0i32;
    let mut slash: Option<usize> = None;
    for (i, c) in v.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            '/' if depth == 0 => {
                if slash.is_some() {
                    return None;
                }
                slash = Some(i);
            }
            _ => {}
        }
    }
    let (horizontal, vertical) = match slash {
        Some(i) => (&v[..i], Some(&v[i + 1..])),
        None => (v, None),
    };
    let parse_side = |side: &str| -> Option<[RadiusValue; 4]> {
        let values: Option<Vec<RadiusValue>> = split_value_tokens(side)
            .iter()
            .map(|t| parse_radius_value(t, font_size))
            .collect();
        expand_radius_values(&values?)
    };
    let horizontal = parse_side(horizontal)?;
    let vertical = match vertical {
        Some(side) => parse_side(side)?,
        None => horizontal,
    };
    let mut corners = [(RadiusValue::Zero, RadiusValue::Zero); 4];
    for (i, corner) in corners.iter_mut().enumerate() {
        *corner = (horizontal[i], vertical[i]);
    }
    Some(BorderRadius { corners })
}

/// Parse a corner longhand: `<length-percentage>{1,2}`
/// (horizontal, then vertical when present).
fn parse_corner_radius(v: &str, font_size: f32) -> Option<(RadiusValue, RadiusValue)> {
    let values: Option<Vec<RadiusValue>> = split_value_tokens(v)
        .iter()
        .map(|t| parse_radius_value(t, font_size))
        .collect();
    match values?.as_slice() {
        [a] => Some((*a, *a)),
        [a, b] => Some((*a, *b)),
        _ => None,
    }
}

/// A custom property name: `--` plus at least one ident
/// character. Names are case-sensitive; escapes in names are
/// outside this subset (such a declaration is dropped, and a
/// `var()` naming one is invalid at computed-value time).
fn is_custom_property_name(name: &str) -> bool {
    name.len() > 2
        && name.starts_with("--")
        && name[2..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || !c.is_ascii())
}

/// Substitute every `var(--name)` / `var(--name, fallback)` in
/// `value` (CSS Variables 1 section 3). `lookup` returns the
/// custom property's computed value, or `None` when it is
/// undefined or guaranteed-invalid, in which case the
/// fallback (itself substituted, commas and nested `var()`
/// included) is used. No fallback, a malformed `var()`, or
/// nesting/output past the caps makes the whole substitution
/// fail: the declaration is invalid at computed-value time.
/// `var(` inside a quoted string is text, not a reference,
/// and a longer function name ending in `var` is not `var()`.
fn substitute_vars(
    value: &str,
    lookup: &mut dyn FnMut(&str) -> Option<String>,
    depth: usize,
) -> Option<String> {
    if depth > 32 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            // Copy the whole UTF-8 char, honouring backslash
            // escapes so `\"` does not end the string.
            let ch_len = utf8_len(b);
            out.push_str(&value[i..i + ch_len]);
            i += ch_len;
            if b == b'\\' && i < bytes.len() {
                let esc_len = utf8_len(bytes[i]);
                out.push_str(&value[i..i + esc_len]);
                i += esc_len;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        let is_var = (b == b'v' || b == b'V')
            && value[i..].len() >= 4
            && value[i + 1..i + 3].eq_ignore_ascii_case("ar")
            && bytes[i + 3] == b'('
            && !out
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !is_var {
            let ch_len = utf8_len(b);
            out.push_str(&value[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        // Parse `var( --name [, fallback] )`.
        let mut j = i + 4;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let name_start = j;
        while j < bytes.len()
            && (bytes[j].is_ascii_alphanumeric()
                || bytes[j] == b'-'
                || bytes[j] == b'_'
                || bytes[j] >= 0x80)
        {
            j += 1;
        }
        let name = &value[name_start..j];
        if !is_custom_property_name(name) {
            return None;
        }
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let (fallback, end) = match bytes.get(j) {
            Some(b')') => (None, j + 1),
            Some(b',') => {
                // Fallback runs to the matching close paren;
                // it may contain commas and nested functions.
                let fb_start = j + 1;
                let mut depth_paren = 1i32;
                let mut k = fb_start;
                let mut fb_quote: Option<u8> = None;
                while k < bytes.len() && depth_paren > 0 {
                    let c = bytes[k];
                    match fb_quote {
                        Some(q) => {
                            if c == b'\\' {
                                k += 1;
                            } else if c == q {
                                fb_quote = None;
                            }
                        }
                        None => match c {
                            b'"' | b'\'' => fb_quote = Some(c),
                            b'(' => depth_paren += 1,
                            b')' => depth_paren -= 1,
                            _ => {}
                        },
                    }
                    k += 1;
                }
                if depth_paren != 0 {
                    return None;
                }
                (Some(value[fb_start..k - 1].trim()), k)
            }
            _ => return None,
        };
        match lookup(name) {
            Some(resolved) => out.push_str(&resolved),
            None => {
                let fallback = fallback?;
                out.push_str(&substitute_vars(fallback, lookup, depth + 1)?);
            }
        }
        if out.len() > 64 * 1024 {
            // Doubling chains (`--a: var(--b) var(--b)` ...)
            // must not expand without bound.
            return None;
        }
        i = end;
    }
    Some(out)
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// Resolve the custom properties declared on this element:
/// substitute `var()` references in their values against the
/// full in-scope map (inherited values arrive already
/// substituted, so a child overriding `--b` does not change
/// an inherited `--a: var(--b)`). Every property in a
/// reference cycle becomes guaranteed-invalid, fallbacks at
/// the reference site inside the cycle do not rescue it, and
/// an unresolvable reference without a fallback does the
/// same (CSS Variables 1 sections 2.2-2.3).
fn resolve_custom_properties(props: &mut [(String, Option<String>)], declared: &[String]) {
    use std::collections::{HashMap, HashSet};
    struct Resolver {
        raw: Vec<(String, Option<String>)>,
        memo: HashMap<String, Option<String>>,
        cyclic: HashSet<String>,
    }
    impl Resolver {
        fn resolve(&mut self, name: &str, stack: &mut Vec<String>) -> Option<String> {
            if let Some(done) = self.memo.get(name) {
                return done.clone();
            }
            if let Some(pos) = stack.iter().position(|n| n == name) {
                for member in &stack[pos..] {
                    self.cyclic.insert(member.clone());
                }
                return None;
            }
            let raw = self
                .raw
                .iter()
                .find(|(n, _)| n == name)
                .and_then(|(_, v)| v.clone());
            let Some(raw) = raw else {
                // Undefined or guaranteed-invalid already.
                self.memo.insert(name.to_string(), None);
                return None;
            };
            if stack.len() >= 128 {
                return None;
            }
            stack.push(name.to_string());
            let substituted = {
                let mut lookup = |n: &str| self.resolve(n, stack);
                substitute_vars(&raw, &mut lookup, 0)
            };
            stack.pop();
            let result = if self.cyclic.contains(name) {
                None
            } else {
                substituted
            };
            self.memo.insert(name.to_string(), result.clone());
            result
        }
    }
    let mut resolver = Resolver {
        raw: props.to_vec(),
        memo: HashMap::new(),
        cyclic: HashSet::new(),
    };
    for name in declared {
        let mut stack = Vec::new();
        resolver.resolve(name, &mut stack);
    }
    for (name, value) in props.iter_mut() {
        if declared.iter().any(|d| d == name) {
            if let Some(resolved) = resolver.memo.get(name) {
                *value = resolved.clone();
            }
        }
    }
}

/// Invalid at computed-value time: the property computes to
/// `unset` (inherited value for inherited properties, initial
/// otherwise), and the earlier cascaded declaration does not
/// revive. `snapshot` is the style before this element's
/// declarations (UA + inherited), which is exactly that
/// unset value in this engine's model.
fn restore_unset(style: &mut ComputedStyle, snapshot: &ComputedStyle, name: &str) {
    match name {
        "color" => style.color = snapshot.color,
        "opacity" => style.opacity = snapshot.opacity,
        "text-transform" => style.text_transform = snapshot.text_transform,
        "content" => style.content = snapshot.content.clone(),
        "animation"
        | "animation-name"
        | "animation-duration"
        | "animation-delay"
        | "animation-timing-function"
        | "animation-iteration-count"
        | "animation-direction"
        | "animation-fill-mode"
        | "animation-play-state" => style.animations = snapshot.animations.clone(),
        "transition"
        | "transition-property"
        | "transition-duration"
        | "transition-delay"
        | "transition-timing-function" => style.transitions = snapshot.transitions.clone(),
        "background" | "background-color" => style.background = snapshot.background,
        "font-size" => style.font_size = snapshot.font_size,
        "font-weight" => style.bold = snapshot.bold,
        "font-style" => style.italic = snapshot.italic,
        "font-family" => {
            style.font_family = snapshot.font_family.clone();
            style.monospace = snapshot.monospace;
        }
        "text-align" => style.align = snapshot.align,
        "text-decoration" | "text-decoration-line" => style.underline = snapshot.underline,
        "display" => style.display = snapshot.display,
        "visibility" => {
            style.display = snapshot.display;
            style.visibility_hidden = snapshot.visibility_hidden;
        }
        "margin" => {
            style.margin = snapshot.margin;
            style.margin_auto_lr = snapshot.margin_auto_lr;
        }
        "margin-top" => style.margin[0] = snapshot.margin[0],
        "margin-right" => style.margin[1] = snapshot.margin[1],
        "margin-bottom" => style.margin[2] = snapshot.margin[2],
        "margin-left" => style.margin[3] = snapshot.margin[3],
        "padding" => style.padding = snapshot.padding,
        "padding-top" => style.padding[0] = snapshot.padding[0],
        "padding-right" => style.padding[1] = snapshot.padding[1],
        "padding-bottom" => style.padding[2] = snapshot.padding[2],
        "padding-left" => style.padding[3] = snapshot.padding[3],
        "width" => {
            style.width = snapshot.width;
            style.width_pct = snapshot.width_pct;
        }
        "height" | "max-height" => {
            style.height = snapshot.height;
            style.height_pct = snapshot.height_pct;
        }
        "max-width" => style.max_width = snapshot.max_width,
        "min-width" => style.min_width = snapshot.min_width,
        "min-height" => style.min_height = snapshot.min_height,
        "line-height" => style.line_height = snapshot.line_height,
        "border" | "border-top" | "border-bottom" | "border-width" | "border-color" => {
            style.border_width = snapshot.border_width;
            style.border_color = snapshot.border_color;
        }
        "border-radius"
        | "border-top-left-radius"
        | "border-start-start-radius"
        | "border-top-right-radius"
        | "border-start-end-radius"
        | "border-bottom-right-radius"
        | "border-end-end-radius"
        | "border-bottom-left-radius"
        | "border-end-start-radius" => style.border_radius = snapshot.border_radius,
        "flex-direction" | "flex-flow" => {
            style.flex_direction = snapshot.flex_direction;
            style.flex_wrap = snapshot.flex_wrap;
        }
        "flex-wrap" => style.flex_wrap = snapshot.flex_wrap,
        "justify-content" | "place-content" => {
            style.justify = snapshot.justify;
            style.align_content = snapshot.align_content;
        }
        "align-items" => style.align_items = snapshot.align_items,
        "align-self" => style.align_self = snapshot.align_self,
        "align-content" => style.align_content = snapshot.align_content,
        "justify-items" => style.justify_items = snapshot.justify_items,
        "justify-self" => style.justify_self = snapshot.justify_self,
        "place-items" => {
            style.align_items = snapshot.align_items;
            style.justify_items = snapshot.justify_items;
        }
        "place-self" => {
            style.align_self = snapshot.align_self;
            style.justify_self = snapshot.justify_self;
        }
        "gap" => {
            style.gap_row = snapshot.gap_row;
            style.gap_col = snapshot.gap_col;
        }
        "row-gap" => style.gap_row = snapshot.gap_row,
        "column-gap" => style.gap_col = snapshot.gap_col,
        "flex-grow" => style.flex_grow = snapshot.flex_grow,
        "flex-shrink" => style.flex_shrink = snapshot.flex_shrink,
        "flex-basis" => {
            style.flex_basis = snapshot.flex_basis;
            style.flex_basis_pct = snapshot.flex_basis_pct;
        }
        "flex" => {
            style.flex_grow = snapshot.flex_grow;
            style.flex_shrink = snapshot.flex_shrink;
            style.flex_basis = snapshot.flex_basis;
            style.flex_basis_pct = snapshot.flex_basis_pct;
        }
        "order" => style.order = snapshot.order,
        "grid-template-columns" => style.grid_cols = snapshot.grid_cols.clone(),
        "grid-template-rows" => style.grid_rows = snapshot.grid_rows.clone(),
        "grid-column" => {
            style.grid_col_start = snapshot.grid_col_start;
            style.grid_col_end = snapshot.grid_col_end;
            style.grid_col_span = snapshot.grid_col_span;
        }
        "grid-column-start" => style.grid_col_start = snapshot.grid_col_start,
        "grid-column-end" => style.grid_col_end = snapshot.grid_col_end,
        "grid-row" => {
            style.grid_row_start = snapshot.grid_row_start;
            style.grid_row_end = snapshot.grid_row_end;
            style.grid_row_span = snapshot.grid_row_span;
        }
        "grid-row-start" => style.grid_row_start = snapshot.grid_row_start,
        "grid-row-end" => style.grid_row_end = snapshot.grid_row_end,
        "grid-area" => style.grid_area = snapshot.grid_area.clone(),
        "grid-template-areas" => style.grid_areas = snapshot.grid_areas.clone(),
        "grid-auto-flow" => {
            style.grid_auto_flow_column = snapshot.grid_auto_flow_column;
            style.grid_auto_flow_dense = snapshot.grid_auto_flow_dense;
        }
        "position" => style.position = snapshot.position,
        "float" => style.float = snapshot.float,
        "clear" => style.clear = snapshot.clear,
        "top" => style.offsets[0] = snapshot.offsets[0],
        "right" => style.offsets[1] = snapshot.offsets[1],
        "bottom" => style.offsets[2] = snapshot.offsets[2],
        "left" => style.offsets[3] = snapshot.offsets[3],
        "inset" => style.offsets = snapshot.offsets,
        "z-index" => style.z_index = snapshot.z_index,
        "overflow" | "overflow-x" | "overflow-y" => {
            style.overflow_x = snapshot.overflow_x;
            style.overflow_y = snapshot.overflow_y;
            style.overflow_bfc = snapshot.overflow_bfc;
        }
        "contain" => style.contain = snapshot.contain,
        "contain-intrinsic-width" | "contain-intrinsic-height" | "contain-intrinsic-size" => {
            style.contain_intrinsic_w = snapshot.contain_intrinsic_w;
            style.contain_intrinsic_h = snapshot.contain_intrinsic_h;
        }
        _ => {}
    }
}

/// Apply one element's cascaded declarations (all matched
/// rules in cascade order, then inline style). Custom
/// properties are collected first regardless of declaration
/// order, because `var()` substitution happens at
/// computed-value time against the element's final custom
/// property values: `.a { color: var(--c) } .a { --c: red }`
/// is red. `inherited_custom` is the parent's computed map,
/// for `inherit`/`unset` on a custom property.
fn apply_declarations(
    style: &mut ComputedStyle,
    decls: &[(String, String)],
    inherited_custom: &[(String, Option<String>)],
) {
    let mut declared: Vec<String> = Vec::new();
    for (name, value) in decls {
        if !is_custom_property_name(name) {
            continue;
        }
        if !declared.contains(name) {
            declared.push(name.clone());
        }
        let set = |style: &mut ComputedStyle, v: Option<String>| {
            if let Some(slot) = style.custom_properties.iter_mut().find(|(n, _)| n == name) {
                slot.1 = v;
            } else {
                style.custom_properties.push((name.clone(), v));
            }
        };
        match value.trim().to_ascii_lowercase().as_str() {
            // `initial` is the guaranteed-invalid value.
            "initial" => set(style, None),
            // Custom properties are inherited by default, so
            // `unset` is `inherit`; `revert`/`revert-layer`
            // approximate as `inherit` (no origin tracking).
            "inherit" | "unset" | "revert" | "revert-layer" => {
                match inherited_custom.iter().find(|(n, _)| n == name) {
                    Some((_, v)) => set(style, v.clone()),
                    None => style.custom_properties.retain(|(n, _)| n != name),
                }
            }
            _ => set(style, Some(value.trim().to_string())),
        }
    }
    if !declared.is_empty() {
        resolve_custom_properties(&mut style.custom_properties, &declared);
    }
    let snapshot = style.clone();
    // `em` in every other property resolves against this
    // element's own computed font-size (CSS Values 4 6.1.1),
    // wherever `font-size` sits in the cascade, so
    // `width: 10em; font-size: 20px` is 200px. Settle the
    // final size first on a probe that sees only the
    // `font-size` declarations (so it never probes again);
    // those declarations still see the running value in
    // cascade order, as before.
    let is_font_size = |name: &str| name == "font-size";
    let final_font_size = (decls.iter().any(|(n, _)| is_font_size(n))
        && decls
            .iter()
            .any(|(n, _)| !is_font_size(n) && !is_custom_property_name(n)))
    .then(|| {
        let font_decls: Vec<(String, String)> = decls
            .iter()
            .filter(|(n, _)| is_font_size(n))
            .cloned()
            .collect();
        let mut probe = style.clone();
        apply_declarations(&mut probe, &font_decls, inherited_custom);
        probe.font_size
    });
    let mut running_font_size = style.font_size;
    let mut font_size_pending = false;
    if let Some(size) = final_font_size {
        style.font_size = size;
    }
    // Display value before `visibility: hidden` forced it to
    // none in this cascade, so a later `visibility: visible`
    // (higher tier) restores the box instead of leaving the
    // element gone. An authored `display` declaration after
    // the visibility one clears this (it wins outright).
    let mut visibility_forced_display: Option<Display> = style.display_before_visibility;
    for (name, value) in decls {
        if let Some(size) = final_font_size.filter(|_| font_size_pending) {
            running_font_size = style.font_size;
            style.font_size = size;
            font_size_pending = false;
        }
        if is_custom_property_name(name) {
            continue;
        }
        if final_font_size.is_some() && is_font_size(name) {
            style.font_size = running_font_size;
            font_size_pending = true;
        }
        let substituted = {
            let props = &style.custom_properties;
            let mut lookup = |n: &str| {
                props
                    .iter()
                    .find(|(p, _)| p == n)
                    .and_then(|(_, v)| v.clone())
            };
            substitute_vars(value, &mut lookup, 0)
        };
        let Some(substituted) = substituted.filter(|v| !v.trim().is_empty()) else {
            restore_unset(style, &snapshot, name);
            continue;
        };
        let v = substituted.as_str();
        match name.as_str() {
            "color" => {
                if let Some(c) = CssColor::parse(v) {
                    style.color = c;
                }
            }
            "background-color" => {
                style.background = CssColor::parse(v).filter(|c| c.a > 0);
            }
            "background" => {
                // Whole value first (rgb() may contain spaces),
                // then first color token; images/gradients ignored.
                if let Some(c) = CssColor::parse(v) {
                    if c.a > 0 {
                        style.background = Some(c);
                    }
                }
                for token in v.split_whitespace() {
                    if let Some(c) = CssColor::parse(token) {
                        if c.a > 0 {
                            style.background = Some(c);
                        }
                        break;
                    }
                }
            }
            "font-size" => {
                let size = match v.trim().to_ascii_lowercase().as_str() {
                    "xx-small" => Some(9.0),
                    "x-small" => Some(10.0),
                    "small" => Some(13.0),
                    "medium" => Some(16.0),
                    "large" => Some(18.0),
                    "x-large" => Some(24.0),
                    "xx-large" => Some(32.0),
                    // Percentages (plain or inside calc())
                    // resolve against the inherited font size,
                    // which style.font_size still holds here
                    // unless an earlier font-size declaration
                    // in this cascade already replaced it.
                    other => parse_length_pct(other, style.font_size)
                        .map(|(px, pct)| px + pct / 100.0 * style.font_size),
                };
                if let Some(size) = size {
                    style.font_size = size.clamp(8.0, 96.0);
                }
            }
            "font-weight" => {
                let lower = v.trim().to_ascii_lowercase();
                style.bold = matches!(lower.as_str(), "bold" | "bolder")
                    || lower.parse::<u32>().map(|w| w >= 600).unwrap_or(false);
            }
            "font-style" => {
                style.italic = matches!(v.trim(), "italic" | "oblique");
            }
            "font-family" => {
                let lower = v.to_ascii_lowercase();
                style.monospace = lower.contains("mono")
                    || lower.contains("courier")
                    || lower.contains("consolas");
                style.font_family = crate::webfonts::parse_font_family_list(v);
            }
            "text-align" => {
                if let Some(a) = parse_align(v) {
                    style.align = a;
                }
            }
            "text-decoration" | "text-decoration-line" => {
                style.underline = v.contains("underline");
            }
            "opacity" => {
                let t = v.trim();
                let parsed = if let Some(pct) = t.strip_suffix('%') {
                    pct.trim().parse::<f32>().ok().map(|n| n / 100.0)
                } else {
                    t.parse::<f32>().ok()
                };
                if let Some(own) = parsed.filter(|n| n.is_finite()) {
                    // Snapshot holds the inherited accumulation;
                    // later declarations override, not multiply.
                    style.opacity = snapshot.opacity * own.clamp(0.0, 1.0);
                }
            }
            "text-transform" => {
                style.text_transform = match v.trim().to_ascii_lowercase().as_str() {
                    "uppercase" => TextTransform::Uppercase,
                    "lowercase" => TextTransform::Lowercase,
                    "capitalize" => TextTransform::Capitalize,
                    _ => TextTransform::None,
                };
            }
            "content" => {
                style.content = Some(v.trim().to_string());
            }
            "animation" => {
                if let Some(specs) = crate::css_anim::parse_animation_shorthand(v) {
                    style.animations = specs;
                }
            }
            "animation-name"
            | "animation-duration"
            | "animation-delay"
            | "animation-timing-function"
            | "animation-iteration-count"
            | "animation-direction"
            | "animation-fill-mode"
            | "animation-play-state" => {
                crate::css_anim::apply_animation_longhand(&mut style.animations, name, v);
            }
            "transition" => {
                if let Some(specs) = crate::css_anim::parse_transition_shorthand(v) {
                    style.transitions = specs;
                }
            }
            "transition-property"
            | "transition-duration"
            | "transition-delay"
            | "transition-timing-function" => {
                crate::css_anim::apply_transition_longhand(&mut style.transitions, name, v);
            }
            "display" => {
                style.display = match v.trim().to_ascii_lowercase().as_str() {
                    "none" => Display::None,
                    "inline" => Display::Inline,
                    "inline-block" => Display::InlineBlock,
                    // inline-flex/grid are block-level here (the
                    // container still lays out as flex/grid).
                    "flex" | "inline-flex" => Display::Flex,
                    "grid" | "inline-grid" => Display::Grid,
                    _ => Display::Block,
                };
                visibility_forced_display = None;
            }
            "visibility" => match v.trim().to_ascii_lowercase().as_str() {
                "hidden" | "collapse" => {
                    if visibility_forced_display.is_none() && style.display != Display::None {
                        visibility_forced_display = Some(style.display);
                    }
                    style.visibility_hidden = true;
                    style.display = Display::None;
                }
                "visible" => {
                    style.visibility_hidden = false;
                    if let Some(display) = visibility_forced_display.take() {
                        style.display = display;
                    }
                }
                _ => {}
            },
            "margin" => apply_box(
                &mut style.margin,
                &mut style.margin_auto_lr,
                v,
                style.font_size,
            ),
            "padding" => {
                let mut auto = false;
                apply_box(&mut style.padding, &mut auto, v, style.font_size);
            }
            "margin-top" => set_side(&mut style.margin[0], v, style.font_size),
            "margin-right" => set_side(&mut style.margin[1], v, style.font_size),
            "margin-bottom" => set_side(&mut style.margin[2], v, style.font_size),
            "margin-left" => set_side(&mut style.margin[3], v, style.font_size),
            "padding-top" => set_side(&mut style.padding[0], v, style.font_size),
            "padding-right" => set_side(&mut style.padding[1], v, style.font_size),
            "padding-bottom" => set_side(&mut style.padding[2], v, style.font_size),
            "padding-left" => set_side(&mut style.padding[3], v, style.font_size),
            "width" => {
                // Plain length, plain percentage, or a mixed
                // calc() sum; `auto`/invalid clears both, as
                // before.
                let parsed = parse_length_pct(v, style.font_size);
                store_length_pct(&mut style.width, &mut style.width_pct, parsed);
            }
            "max-width" => style.max_width = parse_length(v, style.font_size),
            "line-height" => {
                let t = v.trim();
                if let Ok(n) = t.parse::<f32>() {
                    style.line_height = n.clamp(0.8, 3.0);
                } else if let Some((px, pct)) = parse_length_pct(t, style.font_size) {
                    // Percentage line-height is relative to the
                    // element's own font size.
                    if style.font_size > 0.0 {
                        let resolved = px + pct / 100.0 * style.font_size;
                        style.line_height = (resolved / style.font_size).clamp(0.8, 3.0);
                    }
                }
            }
            "border" | "border-top" | "border-bottom" => {
                for token in split_value_tokens(v) {
                    if let Some(w) = parse_length(token, style.font_size) {
                        if w > 0.0 && w < 40.0 {
                            style.border_width = w;
                        }
                    } else if let Some(c) = CssColor::parse(token) {
                        style.border_color = Some(c);
                    }
                }
                if v.trim() == "none" || v.trim() == "0" {
                    style.border_width = 0.0;
                }
            }
            "border-width" => {
                if let Some(w) = parse_length(v, style.font_size) {
                    style.border_width = w.clamp(0.0, 40.0);
                }
            }
            "border-color" => style.border_color = CssColor::parse(v),
            "border-radius" => {
                if let Some(radius) = parse_border_radius(v, style.font_size) {
                    style.border_radius = radius;
                }
            }
            // Corner longhands; logical names map under the
            // engine's LTR assumption (start=left, end=right).
            "border-top-left-radius" | "border-start-start-radius" => {
                if let Some(corner) = parse_corner_radius(v, style.font_size) {
                    style.border_radius.corners[0] = corner;
                }
            }
            "border-top-right-radius" | "border-start-end-radius" => {
                if let Some(corner) = parse_corner_radius(v, style.font_size) {
                    style.border_radius.corners[1] = corner;
                }
            }
            "border-bottom-right-radius" | "border-end-end-radius" => {
                if let Some(corner) = parse_corner_radius(v, style.font_size) {
                    style.border_radius.corners[2] = corner;
                }
            }
            "border-bottom-left-radius" | "border-end-start-radius" => {
                if let Some(corner) = parse_corner_radius(v, style.font_size) {
                    style.border_radius.corners[3] = corner;
                }
            }
            "height" => {
                // Layout does not yet resolve height
                // percentages (no containing-block height is
                // threaded through), so a value with a
                // percentage component records the percentage
                // and leaves the px height unset: storing the
                // px part of `calc(100% - 10px)` alone would
                // size the box at -10px. A pure-length calc()
                // sizes the box normally.
                match parse_length_pct(v, style.font_size) {
                    Some((px, pct)) if pct == 0.0 => {
                        style.height = Some(px);
                        style.height_pct = None;
                    }
                    Some((_, pct)) => {
                        style.height = None;
                        style.height_pct = Some(pct);
                    }
                    None => {
                        style.height = None;
                        style.height_pct = None;
                    }
                }
            }
            "min-width" => style.min_width = parse_length(v, style.font_size),
            "min-height" => style.min_height = parse_length(v, style.font_size),
            "max-height" => {
                // Fold into height cap via min() at layout time is
                // overkill for the subset; treat as height when
                // no explicit height is set.
                if style.height.is_none() {
                    style.height = parse_length(v, style.font_size);
                }
            }
            "flex-direction" => {
                style.flex_direction = match v.trim().to_ascii_lowercase().as_str() {
                    "row-reverse" => FlexDirection::RowReverse,
                    "column" => FlexDirection::Column,
                    "column-reverse" => FlexDirection::ColumnReverse,
                    _ => FlexDirection::Row,
                };
            }
            "flex-wrap" => {
                style.flex_wrap = matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "wrap" | "wrap-reverse"
                );
            }
            "flex-flow" => {
                for token in v.split_whitespace() {
                    match token.to_ascii_lowercase().as_str() {
                        "row" => style.flex_direction = FlexDirection::Row,
                        "row-reverse" => style.flex_direction = FlexDirection::RowReverse,
                        "column" => style.flex_direction = FlexDirection::Column,
                        "column-reverse" => style.flex_direction = FlexDirection::ColumnReverse,
                        "wrap" | "wrap-reverse" => style.flex_wrap = true,
                        "nowrap" => style.flex_wrap = false,
                        _ => {}
                    }
                }
            }
            "justify-content" => {
                style.justify = parse_justify(v).unwrap_or(style.justify);
            }
            "align-items" => {
                if let Some(a) = parse_align_items(v) {
                    style.align_items = a;
                }
            }
            "align-self" => {
                style.align_self = if v.trim().eq_ignore_ascii_case("auto") {
                    None
                } else {
                    parse_align_items(v)
                };
            }
            "align-content" => {
                if let Some(j) = parse_justify(v) {
                    style.align_content = j;
                }
            }
            "justify-items" => {
                if let Some(a) = parse_align_items(v) {
                    style.justify_items = a;
                }
            }
            "justify-self" => {
                style.justify_self = if v.trim().eq_ignore_ascii_case("auto") {
                    None
                } else {
                    parse_align_items(v)
                };
            }
            "place-items" => {
                let parts: Vec<&str> = v.split_whitespace().collect();
                if let Some(a) = parts.first().and_then(|p| parse_align_items(p)) {
                    style.align_items = a;
                    style.justify_items = a;
                }
                if let Some(a) = parts.get(1).and_then(|p| parse_align_items(p)) {
                    style.justify_items = a;
                }
            }
            "place-content" => {
                let parts: Vec<&str> = v.split_whitespace().collect();
                if let Some(j) = parts.first().and_then(|p| parse_justify(p)) {
                    style.align_content = j;
                    style.justify = j;
                }
                if let Some(j) = parts.get(1).and_then(|p| parse_justify(p)) {
                    style.justify = j;
                }
            }
            "place-self" => {
                let parts: Vec<&str> = v.split_whitespace().collect();
                if let Some(a) = parts.first().and_then(|p| parse_align_items(p)) {
                    style.align_self = Some(a);
                    style.justify_self = Some(a);
                }
                if let Some(a) = parts.get(1).and_then(|p| parse_align_items(p)) {
                    style.justify_self = Some(a);
                }
            }
            "gap" => {
                let parts: Vec<f32> = split_value_tokens(v)
                    .iter()
                    .filter_map(|p| parse_length(p, style.font_size))
                    .collect();
                if let Some(first) = parts.first() {
                    style.gap_row = first.clamp(0.0, 200.0);
                    style.gap_col = parts.get(1).copied().unwrap_or(*first).clamp(0.0, 200.0);
                }
            }
            "row-gap" => {
                if let Some(px) = parse_length(v, style.font_size) {
                    style.gap_row = px.clamp(0.0, 200.0);
                }
            }
            "column-gap" => {
                if let Some(px) = parse_length(v, style.font_size) {
                    style.gap_col = px.clamp(0.0, 200.0);
                }
            }
            "flex-grow" => {
                if let Ok(n) = v.trim().parse::<f32>() {
                    style.flex_grow = n.clamp(0.0, 100.0);
                }
            }
            "flex-shrink" => {
                if let Ok(n) = v.trim().parse::<f32>() {
                    style.flex_shrink = n.clamp(0.0, 100.0);
                }
            }
            "flex-basis" => apply_flex_basis(style, v),
            "flex" => {
                // `flex: <grow> [<shrink>] [<basis>]`, `flex: none`,
                // `flex: auto`, `flex: 1`.
                let t = v.trim().to_ascii_lowercase();
                match t.as_str() {
                    "none" => {
                        style.flex_grow = 0.0;
                        style.flex_shrink = 0.0;
                        style.flex_basis = None;
                        style.flex_basis_pct = None;
                    }
                    "auto" => {
                        style.flex_grow = 1.0;
                        style.flex_shrink = 1.0;
                    }
                    "initial" => {
                        style.flex_grow = 0.0;
                        style.flex_shrink = 1.0;
                    }
                    _ => {
                        let mut numbers = Vec::new();
                        for token in split_value_tokens(&t) {
                            if let Ok(n) = token.parse::<f32>() {
                                numbers.push(n);
                            } else {
                                apply_flex_basis(style, token);
                            }
                        }
                        if let Some(g) = numbers.first() {
                            style.flex_grow = g.clamp(0.0, 100.0);
                            style.flex_shrink = 1.0;
                            if numbers.len() == 1
                                && style.flex_basis.is_none()
                                && style.flex_basis_pct.is_none()
                            {
                                // `flex: 1` means basis 0%.
                                style.flex_basis_pct = Some(0.0);
                            }
                        }
                        if let Some(sh) = numbers.get(1) {
                            style.flex_shrink = sh.clamp(0.0, 100.0);
                        }
                    }
                }
            }
            "order" => {
                if let Ok(n) = v.trim().parse::<i32>() {
                    style.order = n.clamp(-1000, 1000);
                }
            }
            "grid-template-columns" => {
                style.grid_cols = parse_tracks(v, style.font_size);
            }
            "grid-template-rows" => {
                style.grid_rows = parse_tracks(v, style.font_size);
            }
            "grid-column" => {
                let (start, end, span) = parse_grid_line_pair(v);
                style.grid_col_start = start;
                style.grid_col_end = end;
                if let Some(span) = span {
                    style.grid_col_span = span;
                }
            }
            "grid-column-start" => {
                let (start, _, span) = parse_grid_line_pair(v);
                style.grid_col_start = start;
                if let Some(span) = span {
                    style.grid_col_span = span;
                }
            }
            "grid-column-end" => {
                let (end, _, span) = parse_grid_line_pair(v);
                style.grid_col_end = end;
                if let Some(span) = span {
                    style.grid_col_span = span;
                }
            }
            "grid-row" => {
                let (start, end, span) = parse_grid_line_pair(v);
                style.grid_row_start = start;
                style.grid_row_end = end;
                if let Some(span) = span {
                    style.grid_row_span = span;
                }
            }
            "grid-row-start" => {
                let (start, _, span) = parse_grid_line_pair(v);
                style.grid_row_start = start;
                if let Some(span) = span {
                    style.grid_row_span = span;
                }
            }
            "grid-row-end" => {
                let (end, _, span) = parse_grid_line_pair(v);
                style.grid_row_end = end;
                if let Some(span) = span {
                    style.grid_row_span = span;
                }
            }
            "grid-area" => {
                // `<name>` or row-start / col-start / row-end /
                // col-end line forms.
                let t = v.trim();
                if t.contains('/') {
                    let parts: Vec<&str> = t.split('/').collect();
                    let get = |i: usize| {
                        parts
                            .get(i)
                            .map(|p| parse_grid_line_pair(p))
                            .unwrap_or((None, None, None))
                    };
                    let (rs, _, rspan) = get(0);
                    let (cs, _, cspan) = get(1);
                    let (re, _, _) = get(2);
                    let (ce, _, _) = get(3);
                    style.grid_row_start = rs;
                    style.grid_col_start = cs;
                    style.grid_row_end = re;
                    style.grid_col_end = ce;
                    if let Some(span) = rspan {
                        style.grid_row_span = span;
                    }
                    if let Some(span) = cspan {
                        style.grid_col_span = span;
                    }
                    style.grid_area = None;
                } else if is_css_ident(t) {
                    style.grid_area = Some(t.to_string());
                }
            }
            "grid-template-areas" => {
                style.grid_areas = parse_grid_areas(v);
            }
            "grid-auto-flow" => {
                for token in v.split_whitespace() {
                    match token.to_ascii_lowercase().as_str() {
                        "column" => style.grid_auto_flow_column = true,
                        "row" => style.grid_auto_flow_column = false,
                        "dense" => style.grid_auto_flow_dense = true,
                        _ => {}
                    }
                }
            }
            "position" => {
                style.position = match v.trim().to_ascii_lowercase().as_str() {
                    "relative" => Position::Relative,
                    "absolute" => Position::Absolute,
                    "fixed" => Position::Fixed,
                    "sticky" => Position::Sticky,
                    _ => Position::Static,
                };
            }
            "float" => {
                style.float = match v.trim().to_ascii_lowercase().as_str() {
                    "left" | "inline-start" => FloatSide::Left,
                    "right" | "inline-end" => FloatSide::Right,
                    _ => FloatSide::None,
                };
            }
            "clear" => {
                style.clear = match v.trim().to_ascii_lowercase().as_str() {
                    "left" | "inline-start" => Clear::Left,
                    "right" | "inline-end" => Clear::Right,
                    "both" => Clear::Both,
                    _ => Clear::None,
                };
            }
            "top" => style.offsets[0] = parse_offset(v, style.font_size),
            "right" => style.offsets[1] = parse_offset(v, style.font_size),
            "bottom" => style.offsets[2] = parse_offset(v, style.font_size),
            "left" => style.offsets[3] = parse_offset(v, style.font_size),
            "inset" => {
                let parts: Vec<Option<Offset>> = split_value_tokens(v)
                    .iter()
                    .map(|p| parse_offset(p, style.font_size))
                    .collect();
                style.offsets = match parts.len() {
                    1 => [parts[0]; 4],
                    2 => [parts[0], parts[1], parts[0], parts[1]],
                    3 => [parts[0], parts[1], parts[2], parts[1]],
                    4.. => [parts[0], parts[1], parts[2], parts[3]],
                    _ => style.offsets,
                };
            }
            "z-index" => {
                let t = v.trim().to_ascii_lowercase();
                style.z_index = if t == "auto" {
                    None
                } else {
                    t.parse::<i32>().ok().map(|z| z.clamp(-1000, 1000))
                };
            }
            "overflow" | "overflow-x" | "overflow-y" => {
                // Later declarations override earlier ones, so
                // `overflow:hidden` followed by
                // `overflow:visible` really un-clips (and the
                // shorthand takes one value, or two for x/y).
                let parse_axis = |p: &str| match p.to_ascii_lowercase().as_str() {
                    "visible" => Some(Overflow::Visible),
                    "clip" => Some(Overflow::Clip),
                    "hidden" => Some(Overflow::Hidden),
                    "auto" => Some(Overflow::Auto),
                    "scroll" => Some(Overflow::Scroll),
                    _ => None,
                };
                let parts: Vec<Overflow> = v.split_whitespace().filter_map(parse_axis).collect();
                match (name.as_str(), parts.as_slice()) {
                    ("overflow", [x]) => {
                        style.overflow_x = *x;
                        style.overflow_y = *x;
                    }
                    ("overflow", [x, y, ..]) => {
                        style.overflow_x = *x;
                        style.overflow_y = *y;
                    }
                    ("overflow-x", [x, ..]) => style.overflow_x = *x,
                    ("overflow-y", [y, ..]) => style.overflow_y = *y,
                    _ => {}
                }
                style.overflow_bfc =
                    style.overflow_x.is_scrollable() || style.overflow_y.is_scrollable();
            }
            "contain" => {
                // Invalid values drop whole; the cascaded
                // value stands (see Containment::parse).
                if let Some(contain) = Containment::parse(v) {
                    style.contain = contain;
                }
            }
            "contain-intrinsic-width" | "contain-intrinsic-height" => {
                let parsed = parse_contain_intrinsic(v, style.font_size);
                if name == "contain-intrinsic-width" {
                    style.contain_intrinsic_w = parsed;
                } else {
                    style.contain_intrinsic_h = parsed;
                }
            }
            "contain-intrinsic-size" => {
                // One component sets both axes, two set
                // width then height; each is `none`, a length,
                // or `auto <length>`.
                let parts: Vec<&str> = split_value_tokens(v);
                let (w, h) = match parts.as_slice() {
                    [one] => {
                        let one = parse_contain_intrinsic(one, style.font_size);
                        (one, one)
                    }
                    [first, second] if first.eq_ignore_ascii_case("auto") => {
                        let one = parse_contain_intrinsic(second, style.font_size);
                        (one, one)
                    }
                    [first, second] => (
                        parse_contain_intrinsic(first, style.font_size),
                        parse_contain_intrinsic(second, style.font_size),
                    ),
                    // `auto <w> auto <h>` and friends: pair up
                    // the length-bearing components in order.
                    _ => {
                        let mut lengths = parts
                            .iter()
                            .filter(|p| !p.eq_ignore_ascii_case("auto"))
                            .map(|p| parse_contain_intrinsic(p, style.font_size));
                        match (lengths.next(), lengths.next(), lengths.next()) {
                            (Some(w), Some(h), None) => (w, h),
                            (Some(w), None, None) => (w, w),
                            _ => (style.contain_intrinsic_w, style.contain_intrinsic_h),
                        }
                    }
                };
                style.contain_intrinsic_w = w;
                style.contain_intrinsic_h = h;
            }
            _ => {}
        }
    }
    if let Some(size) = final_font_size {
        style.font_size = size;
    }
    style.display_before_visibility = visibility_forced_display;
}

/// One `contain-intrinsic-*` component: `none`, a
/// non-negative length, or `auto <length>` (the remembered
/// size; no store yet, so the length is the placeholder).
fn parse_contain_intrinsic(v: &str, font_size: f32) -> Option<f32> {
    let t = v.trim().to_ascii_lowercase();
    let t = t.strip_prefix("auto ").map(str::trim).unwrap_or(&t);
    if t == "none" || t == "auto" {
        return None;
    }
    parse_length(t, font_size).filter(|n| n.is_finite() && *n >= 0.0)
}

fn parse_justify(v: &str) -> Option<Justify> {
    Some(match v.trim().to_ascii_lowercase().as_str() {
        "center" => Justify::Center,
        "flex-end" | "end" | "right" => Justify::End,
        "space-between" => Justify::SpaceBetween,
        "space-around" => Justify::SpaceAround,
        "space-evenly" => Justify::SpaceEvenly,
        "flex-start" | "start" | "left" => Justify::Start,
        "normal" | "stretch" => Justify::Stretch,
        _ => return None,
    })
}

fn parse_align_items(v: &str) -> Option<AlignItems> {
    Some(match v.trim().to_ascii_lowercase().as_str() {
        "center" => AlignItems::Center,
        "flex-end" | "end" | "self-end" | "right" => AlignItems::End,
        "flex-start" | "start" | "self-start" | "left" | "baseline" => AlignItems::Start,
        "stretch" | "normal" => AlignItems::Stretch,
        _ => return None,
    })
}

fn apply_flex_basis(style: &mut ComputedStyle, v: &str) {
    let t = v.trim();
    if t.eq_ignore_ascii_case("auto") || t.eq_ignore_ascii_case("content") {
        style.flex_basis = None;
        style.flex_basis_pct = None;
    } else {
        let parsed = parse_length_pct(t, style.font_size);
        store_length_pct(&mut style.flex_basis, &mut style.flex_basis_pct, parsed);
    }
}

/// Parse a grid track list: `200px 1fr 2fr`, `repeat(3, 1fr)`,
/// `minmax(120px, 1fr)` (upper bound wins), `auto`, percentages.
/// `repeat(auto-fill/auto-fit, minmax(..))` becomes a single fr
/// track repeated by the layout based on container width is out
/// of subset scope: it degrades to one `1fr` column.
pub fn parse_tracks(v: &str, font_size: f32) -> Vec<TrackSize> {
    let mut out = Vec::new();
    let mut rest = v.trim();
    while !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix("repeat(") {
            let Some(close) = matching_paren(inner) else {
                break;
            };
            let args = &inner[..close];
            if let Some((count, tracks)) = args.split_once(',') {
                let tracks = parse_tracks(tracks.trim(), font_size);
                if let Ok(n) = count.trim().parse::<usize>() {
                    for _ in 0..n.min(24) {
                        out.extend(tracks.iter().copied());
                    }
                } else {
                    // auto-fill / auto-fit: one flexible column.
                    out.push(TrackSize::Fr(1.0));
                }
            }
            rest = inner[close + 1..].trim_start();
            continue;
        }
        if let Some(inner) = rest.strip_prefix("minmax(") {
            let Some(close) = matching_paren(inner) else {
                break;
            };
            let args = &inner[..close];
            // Upper bound after the top-level comma; a comma
            // inside a nested min()/clamp() is not the split.
            let mut depth = 0i32;
            let mut upper = args.trim();
            for (i, c) in args.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    ',' if depth == 0 => upper = args[i + 1..].trim(),
                    _ => {}
                }
            }
            out.push(parse_track(upper, font_size));
            rest = inner[close + 1..].trim_start();
            continue;
        }
        // One track token; whitespace inside a calc() sum does
        // not end it.
        let token_end = split_value_tokens(rest)
            .first()
            .map(|t| t.len())
            .unwrap_or(rest.len());
        let token = &rest[..token_end];
        if !token.starts_with('[') {
            // Named lines `[name]` are skipped.
            out.push(parse_track(token, font_size));
        }
        rest = rest[token_end..].trim_start();
    }
    out.truncate(24);
    out
}

/// Parse one side of a grid line pair: `2`, `-1`, `span 3`,
/// `auto`, or a named line (ignored in this subset).
/// Returns (line, span).
fn parse_grid_line_side(v: &str) -> (Option<i32>, Option<usize>) {
    let t = v.trim().to_ascii_lowercase();
    if t.is_empty() || t == "auto" {
        return (None, None);
    }
    if let Some(rest) = t.strip_prefix("span") {
        let n: String = rest
            .trim()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        return (None, n.parse::<usize>().ok().map(|n| n.clamp(1, 24)));
    }
    // A bare integer line; named lines (`main-start`) are not
    // resolved yet and degrade to auto placement.
    match t.parse::<i32>() {
        Ok(n) if n != 0 => (Some(n.clamp(-24, 48)), None),
        _ => (None, None),
    }
}

/// `2 / 4`, `2 / span 3`, `span 2`, `-3 / -1` ->
/// (start line, end line, span).
fn parse_grid_line_pair(v: &str) -> (Option<i32>, Option<i32>, Option<usize>) {
    let mut parts = v.split('/');
    let (start, span_a) = parse_grid_line_side(parts.next().unwrap_or(""));
    let (end, span_b) = match parts.next() {
        Some(p) => parse_grid_line_side(p),
        None => (None, None),
    };
    (start, end, span_b.or(span_a))
}

fn is_css_ident(t: &str) -> bool {
    !t.is_empty()
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !t
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
}

/// `grid-template-areas: "head head" "side main"` -> rows of
/// cell names (`.` = empty cell).
fn parse_grid_areas(v: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut rest = v.trim();
    while let Some(open) = rest.find(['"', '\'']) {
        let quote = rest.as_bytes()[open] as char;
        let after = &rest[open + 1..];
        let Some(close) = after.find(quote) else {
            break;
        };
        let row: Vec<String> = after[..close]
            .split_whitespace()
            .map(|c| c.to_string())
            .collect();
        if !row.is_empty() {
            rows.push(row);
        }
        rest = &after[close + 1..];
        if rows.len() >= 24 {
            break;
        }
    }
    rows
}

fn matching_paren(s: &str) -> Option<usize> {
    let mut depth = 1i32;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_track(token: &str, font_size: f32) -> TrackSize {
    let t = token.trim().to_ascii_lowercase();
    if t == "auto" || t == "min-content" || t == "max-content" {
        return TrackSize::Auto;
    }
    if let Some(fr) = t.strip_suffix("fr") {
        return TrackSize::Fr(fr.parse::<f32>().unwrap_or(1.0).clamp(0.0, 100.0));
    }
    // Plain percentage, or a calc() reducing to a pure length
    // or pure percentage. A mixed sum has no TrackSize form
    // and degrades to auto, like other out-of-subset tracks.
    match parse_length_pct(&t, font_size) {
        Some((px, pct)) if pct == 0.0 => TrackSize::Px(px.max(0.0)),
        Some((px, pct)) if px == 0.0 => TrackSize::Pct(pct.clamp(0.0, 400.0)),
        _ => TrackSize::Auto,
    }
}

fn set_side(side: &mut f32, v: &str, font_size: f32) {
    if let Some(px) = parse_length(v, font_size) {
        *side = px.clamp(-200.0, 400.0);
    }
}

fn apply_box(box4: &mut [f32; 4], auto_lr: &mut bool, v: &str, font_size: f32) {
    let parts: Vec<&str> = split_value_tokens(v);
    let vals: Vec<f32> = parts
        .iter()
        .map(|p| {
            parse_length(p, font_size)
                .unwrap_or(0.0)
                .clamp(-200.0, 400.0)
        })
        .collect();
    *auto_lr = parts.iter().any(|p| *p == "auto");
    *box4 = match vals.len() {
        1 => [vals[0]; 4],
        2 => [vals[0], vals[1], vals[0], vals[1]],
        3 => [vals[0], vals[1], vals[2], vals[1]],
        4.. => [vals[0], vals[1], vals[2], vals[3]],
        _ => *box4,
    };
    if *auto_lr {
        box4[1] = 0.0;
        box4[3] = 0.0;
    }
}

/// Global cascade-layer creation order across the document's
/// sheets: each sheet's declared order first (in sheet
/// order), then any rule layers not declared (hand-built
/// rules), parents before children.
fn document_layer_index(doc: &Document) -> HashMap<Vec<String>, usize> {
    let mut index: HashMap<Vec<String>, usize> = HashMap::new();
    let add = |path: &[String], index: &mut HashMap<Vec<String>, usize>| {
        for len in 1..=path.len() {
            let prefix = path[..len].to_vec();
            if !index.contains_key(&prefix) {
                let next = index.len();
                index.insert(prefix, next);
            }
        }
    };
    for sheet in &doc.stylesheets {
        for path in &sheet.layer_order {
            add(path, &mut index);
        }
    }
    for sheet in &doc.stylesheets {
        for rule in &sheet.rules {
            if let Some(layer) = &rule.layer {
                add(layer, &mut index);
            }
        }
    }
    index
}

/// Layer precedence for normal declarations (greater wins):
/// unlayered beats layered; between layers, the later-created
/// sibling wins at the first differing path segment, and a
/// parent layer's own rules (unlayered within the parent)
/// beat its sublayers. `!important` reverses all of it.
fn cmp_layer_precedence(
    a: &Option<Vec<String>>,
    b: &Option<Vec<String>>,
    index: &HashMap<Vec<String>, usize>,
    important: bool,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let normal = match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            let mut ordering = Ordering::Equal;
            for i in 0..a.len().min(b.len()) {
                if a[i] != b[i] {
                    let a_index = index.get(&a[..=i]).copied().unwrap_or(usize::MAX);
                    let b_index = index.get(&b[..=i]).copied().unwrap_or(usize::MAX);
                    ordering = a_index.cmp(&b_index);
                    break;
                }
            }
            if ordering == Ordering::Equal && a.len() != b.len() {
                // Shorter path is the parent layer itself.
                ordering = b.len().cmp(&a.len());
            }
            ordering
        }
    };
    if important {
        normal.reverse()
    } else {
        normal
    }
}

/// One cascade-ordered declaration list, lowest precedence
/// first (apply_declarations lets later declarations win):
/// author normal (layer, specificity, order), inline normal,
/// author `!important` (reversed layer, specificity, order),
/// inline `!important`. There is no user/UA `!important`
/// origin in this engine (UA styles are the base style, not
/// declarations).
fn cascade_ordered_declarations(
    doc: &Document,
    matched: &[((u32, u32, u32), usize, &StyleRule)],
    inline: &[Declaration],
) -> Vec<(String, String)> {
    let layer_index = if matched.iter().any(|(_, _, rule)| rule.layer.is_some()) {
        document_layer_index(doc)
    } else {
        HashMap::new()
    };
    let mut decls: Vec<(String, String)> = Vec::new();
    for tier_important in [false, true] {
        let mut rules: Vec<&((u32, u32, u32), usize, &StyleRule)> = matched.iter().collect();
        rules.sort_by(|a, b| {
            cmp_layer_precedence(&a.2.layer, &b.2.layer, &layer_index, tier_important)
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        for (_, _, rule) in rules {
            for decl in rule.declarations_full() {
                if decl.important == tier_important {
                    decls.push((decl.name, decl.value));
                }
            }
        }
        for decl in inline {
            if decl.important == tier_important {
                decls.push((decl.name.clone(), decl.value.clone()));
            }
        }
    }
    decls
}

fn computed_style(doc: &Document, path: &[&Element], parent: &ComputedStyle) -> ComputedStyle {
    let el = path.last().unwrap();
    let mut style = ua_style(el, parent);
    let mut matched: Vec<((u32, u32, u32), usize, &StyleRule)> = Vec::new();
    let mut order = 0usize;
    for sheet in &doc.stylesheets {
        for rule in &sheet.rules {
            let media_ok = rule
                .media
                .as_ref()
                .is_none_or(|media| media.matches(&doc.media_env));
            if media_ok && rule.selector.pseudo_element().is_none() && rule.selector.matches(path) {
                matched.push((rule.selector.specificity, order, rule));
            }
            order += 1;
        }
    }
    // One cascade-ordered list, applied in a single call so
    // `var()` sees custom properties from every matched rule
    // and the inline style, wherever they were declared.
    let inline = el
        .attr("style")
        .map(parse_declarations_full)
        .unwrap_or_default();
    let decls = cascade_ordered_declarations(doc, &matched, &inline);
    apply_declarations(&mut style, &decls, &parent.custom_properties);
    style
}

/// Computed style of the element at a child-index path (the
/// JS/layout addressing: root is `[]`, each step indexes
/// `children`, text nodes included), plus its parent's
/// computed style. Ancestors are cascaded in turn so
/// inheritance and custom properties are the real ones
/// layout uses. `None` when the path does not address an
/// element.
pub fn computed_style_at(
    doc: &Document,
    index_path: &[usize],
) -> Option<(ComputedStyle, ComputedStyle)> {
    fn walk<'a>(
        doc: &Document,
        el: &'a Element,
        rest: &[usize],
        el_path: &mut Vec<&'a Element>,
        parent: &ComputedStyle,
    ) -> Option<(ComputedStyle, ComputedStyle)> {
        el_path.push(el);
        let style = computed_style(doc, el_path, parent);
        let out = match rest.split_first() {
            None => Some((style, parent.clone())),
            Some((&index, tail)) => match el.children.get(index) {
                Some(Node::Element(child)) => walk(doc, child, tail, el_path, &style),
                _ => None,
            },
        };
        el_path.pop();
        out
    }
    walk(
        doc,
        &doc.root,
        index_path,
        &mut Vec::new(),
        &ComputedStyle::default(),
    )
}

/// Computed style of a detached element (not in the
/// document): UA defaults for its tag plus its inline style,
/// no author sheets -- what browsers report for an element
/// that was never inserted. Parent style is the initial one.
pub fn computed_style_detached(el: &Element) -> (ComputedStyle, ComputedStyle) {
    let parent = ComputedStyle::default();
    let mut style = ua_style(el, &parent);
    if let Some(inline) = el.attr("style") {
        let decls: Vec<(String, String)> = parse_declarations_full(inline)
            .into_iter()
            .filter(|d| !d.important)
            .chain(
                parse_declarations_full(inline)
                    .into_iter()
                    .filter(|d| d.important),
            )
            .map(|d| (d.name, d.value))
            .collect();
        apply_declarations(&mut style, &decls, &parent.custom_properties);
    }
    (style, parent)
}

/// Computed style of an element's `::before`/`::after`
/// pseudo box at a child-index path, whether or not a
/// `content` declaration generates a box (browsers report
/// the style either way). `which` is `"before"`/`"after"`.
pub fn pseudo_computed_style_at(
    doc: &Document,
    index_path: &[usize],
    which: &str,
) -> Option<(ComputedStyle, ComputedStyle)> {
    let pseudo = match which {
        "before" => PseudoClass::Before,
        "after" => PseudoClass::After,
        _ => return None,
    };
    // Rebuild the element path for selector matching.
    let mut el_path: Vec<&Element> = vec![&doc.root];
    let mut el = &doc.root;
    for &index in index_path {
        match el.children.get(index) {
            Some(Node::Element(child)) => {
                el = child;
                el_path.push(child);
            }
            _ => return None,
        }
    }
    let (element_style, _) = computed_style_at(doc, index_path)?;
    Some((
        pseudo_style(doc, &el_path, &element_style, &pseudo),
        element_style,
    ))
}

/// Serialize a computed style as CSS longhand declarations
/// for the CSSOM `getComputedStyle` surface. Only properties
/// the engine actually models are listed (plus custom
/// properties in scope); a property the engine does not
/// model is absent rather than reported with a fabricated
/// initial value, so `getPropertyValue` returns "" for it
/// exactly as for an unknown property. Lengths are px (the
/// computed unit here), percentages stay percentages where
/// the model keeps them unresolved, colors are
/// `rgb()`/`rgba()`. `parent` is needed to report the
/// element's own `opacity` (the field stores the inherited
/// accumulation).
pub fn serialize_computed_style(
    style: &ComputedStyle,
    parent: &ComputedStyle,
) -> Vec<(String, String)> {
    fn num(v: f32) -> String {
        if v == v.trunc() && v.abs() < 1e7 {
            format!("{}", v as i64)
        } else {
            let text = format!("{v:.3}");
            text.trim_end_matches('0').trim_end_matches('.').to_string()
        }
    }
    fn px(v: f32) -> String {
        format!("{}px", num(v))
    }
    fn color(c: CssColor) -> String {
        if c.a == 255 {
            format!("rgb({}, {}, {})", c.r, c.g, c.b)
        } else {
            format!(
                "rgba({}, {}, {}, {})",
                c.r,
                c.g,
                c.b,
                num(c.a as f32 / 255.0)
            )
        }
    }
    fn length_pct(px_v: Option<f32>, pct: Option<f32>) -> String {
        match (px_v, pct) {
            (Some(a), Some(b)) => format!("calc({}% + {}px)", num(b), num(a)),
            (Some(a), None) => px(a),
            (None, Some(b)) => format!("{}%", num(b)),
            (None, None) => "auto".into(),
        }
    }
    fn justify(j: Justify) -> &'static str {
        match j {
            Justify::Stretch => "normal",
            Justify::Start => "flex-start",
            Justify::Center => "center",
            Justify::End => "flex-end",
            Justify::SpaceBetween => "space-between",
            Justify::SpaceAround => "space-around",
            Justify::SpaceEvenly => "space-evenly",
        }
    }
    fn align_items(a: AlignItems) -> &'static str {
        match a {
            AlignItems::Stretch => "stretch",
            AlignItems::Start => "flex-start",
            AlignItems::Center => "center",
            AlignItems::End => "flex-end",
        }
    }
    fn overflow(o: Overflow) -> &'static str {
        match o {
            Overflow::Visible => "visible",
            Overflow::Clip => "clip",
            Overflow::Hidden => "hidden",
            Overflow::Auto => "auto",
            Overflow::Scroll => "scroll",
        }
    }
    fn tracks(tracks: &[TrackSize]) -> String {
        if tracks.is_empty() {
            return "none".into();
        }
        tracks
            .iter()
            .map(|t| match t {
                TrackSize::Px(v) => px(*v),
                TrackSize::Pct(v) => format!("{}%", num(*v)),
                TrackSize::Fr(v) => format!("{}fr", num(*v)),
                TrackSize::Auto => "auto".into(),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
    let own_opacity = if parent.opacity > 0.0 {
        (style.opacity / parent.opacity).clamp(0.0, 1.0)
    } else {
        style.opacity
    };
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |name: &str, value: String| out.push((name.to_string(), value));
    push(
        "display",
        match style
            .display_before_visibility
            .filter(|_| style.visibility_hidden)
            .unwrap_or(style.display)
        {
            Display::Block => "block",
            Display::Inline => "inline",
            Display::InlineBlock => "inline-block",
            Display::Flex => "flex",
            Display::Grid => "grid",
            Display::None => "none",
        }
        .into(),
    );
    push(
        "position",
        match style.position {
            Position::Static => "static",
            Position::Relative => "relative",
            Position::Absolute => "absolute",
            Position::Fixed => "fixed",
            Position::Sticky => "sticky",
        }
        .into(),
    );
    push(
        "float",
        match style.float {
            FloatSide::None => "none",
            FloatSide::Left => "left",
            FloatSide::Right => "right",
        }
        .into(),
    );
    push(
        "clear",
        match style.clear {
            Clear::None => "none",
            Clear::Left => "left",
            Clear::Right => "right",
            Clear::Both => "both",
        }
        .into(),
    );
    push(
        "visibility",
        if style.visibility_hidden {
            "hidden".into()
        } else {
            "visible".into()
        },
    );
    push("color", color(style.color));
    push(
        "background-color",
        color(style.background.unwrap_or(CssColor {
            r: 0,
            g: 0,
            b: 0,
            a: 0,
        })),
    );
    push("opacity", num(own_opacity));
    push("font-size", px(style.font_size));
    push(
        "font-family",
        if style.font_family.is_empty() {
            if style.monospace {
                "monospace".into()
            } else {
                "sans-serif".into()
            }
        } else {
            style.font_family.join(", ")
        },
    );
    // The model keeps bold as a boolean; 700/400 is the
    // honest serialization of that, not a recovered weight.
    push(
        "font-weight",
        if style.bold {
            "700".into()
        } else {
            "400".into()
        },
    );
    push(
        "font-style",
        if style.italic {
            "italic".into()
        } else {
            "normal".into()
        },
    );
    push(
        "text-align",
        match style.align {
            Align::Left => "left",
            Align::Center => "center",
            Align::Right => "right",
        }
        .into(),
    );
    push(
        "text-transform",
        match style.text_transform {
            TextTransform::None => "none",
            TextTransform::Uppercase => "uppercase",
            TextTransform::Lowercase => "lowercase",
            TextTransform::Capitalize => "capitalize",
        }
        .into(),
    );
    push(
        "text-decoration-line",
        if style.underline {
            "underline".into()
        } else {
            "none".into()
        },
    );
    push("line-height", px(style.line_height * style.font_size));
    for (i, side) in ["top", "right", "bottom", "left"].iter().enumerate() {
        let margin = if style.margin_auto_lr && (i == 1 || i == 3) {
            "auto".into()
        } else {
            px(style.margin[i])
        };
        push(&format!("margin-{side}"), margin);
        push(&format!("padding-{side}"), px(style.padding[i]));
    }
    push("width", length_pct(style.width, style.width_pct));
    push("height", length_pct(style.height, style.height_pct));
    push(
        "min-width",
        style.min_width.map(px).unwrap_or_else(|| "auto".into()),
    );
    push(
        "min-height",
        style.min_height.map(px).unwrap_or_else(|| "auto".into()),
    );
    push(
        "max-width",
        style.max_width.map(px).unwrap_or_else(|| "none".into()),
    );
    for (i, side) in ["top", "right", "bottom", "left"].iter().enumerate() {
        push(
            side,
            match style.offsets[i] {
                Some(Offset::Px(v)) => px(v),
                Some(Offset::Pct(v)) => format!("{}%", num(v)),
                Some(Offset::Calc { px: a, pct: b }) => {
                    format!("calc({}% + {}px)", num(b), num(a))
                }
                None => "auto".into(),
            },
        );
    }
    push(
        "z-index",
        style
            .z_index
            .map(|z| z.to_string())
            .unwrap_or_else(|| "auto".into()),
    );
    push("overflow-x", overflow(style.overflow_x).into());
    push("overflow-y", overflow(style.overflow_y).into());
    push("border-top-width", px(style.border_width));
    push("border-right-width", px(style.border_width));
    push("border-bottom-width", px(style.border_width));
    push("border-left-width", px(style.border_width));
    push(
        "border-top-color",
        color(style.border_color.unwrap_or(style.color)),
    );
    push(
        "border-right-color",
        color(style.border_color.unwrap_or(style.color)),
    );
    push(
        "border-bottom-color",
        color(style.border_color.unwrap_or(style.color)),
    );
    push(
        "border-left-color",
        color(style.border_color.unwrap_or(style.color)),
    );
    for (i, corner) in [
        "border-top-left-radius",
        "border-top-right-radius",
        "border-bottom-right-radius",
        "border-bottom-left-radius",
    ]
    .iter()
    .enumerate()
    {
        let (rx, ry) = style.border_radius.corners[i];
        let fmt = |v: RadiusValue| match v {
            RadiusValue::Zero => "0px".to_string(),
            RadiusValue::Px(v) => px(v),
            RadiusValue::Pct(v) => format!("{}%", num(v)),
        };
        push(
            corner,
            if rx == ry {
                fmt(rx)
            } else {
                format!("{} {}", fmt(rx), fmt(ry))
            },
        );
    }
    push(
        "flex-direction",
        match style.flex_direction {
            FlexDirection::Row => "row",
            FlexDirection::RowReverse => "row-reverse",
            FlexDirection::Column => "column",
            FlexDirection::ColumnReverse => "column-reverse",
        }
        .into(),
    );
    push(
        "flex-wrap",
        if style.flex_wrap {
            "wrap".into()
        } else {
            "nowrap".into()
        },
    );
    push("justify-content", justify(style.justify).into());
    push("align-content", justify(style.align_content).into());
    push("align-items", align_items(style.align_items).into());
    push(
        "align-self",
        style
            .align_self
            .map(|a| align_items(a).to_string())
            .unwrap_or_else(|| "auto".into()),
    );
    push("justify-items", align_items(style.justify_items).into());
    push(
        "justify-self",
        style
            .justify_self
            .map(|a| align_items(a).to_string())
            .unwrap_or_else(|| "auto".into()),
    );
    push("row-gap", px(style.gap_row));
    push("column-gap", px(style.gap_col));
    push("flex-grow", num(style.flex_grow));
    push("flex-shrink", num(style.flex_shrink));
    push(
        "flex-basis",
        length_pct(style.flex_basis, style.flex_basis_pct),
    );
    push("order", style.order.to_string());
    push("grid-template-columns", tracks(&style.grid_cols));
    push("grid-template-rows", tracks(&style.grid_rows));
    push(
        "content",
        style.content.clone().unwrap_or_else(|| "normal".into()),
    );
    for (name, value) in &style.custom_properties {
        // Guaranteed-invalid custom properties serialize as
        // the empty string in computed style.
        push(name, value.clone().unwrap_or_default());
    }
    out
}

// ------------------------------------------------------------------
// Leap-21 animation clock hooks. `crate::anim_clock` owns the
// retained runtime; these three functions are its only view
// into cascade/layout internals: a computed-style walk for
// tick reconciliation, the animatable value set snapshots
// diff, and sampled-value application over a base style.

/// Walk every rendered element's base computed style in
/// document order: (child-index path, element, style, parent
/// style). `display: none` subtrees are skipped whole -- no
/// box, no animation, matching browsers -- so an element
/// that becomes rendered registers its animations then.
pub(crate) fn walk_computed_styles(
    doc: &Document,
    visit: &mut dyn FnMut(&[usize], &Element, &ComputedStyle, &ComputedStyle),
) {
    fn walk<'a>(
        doc: &Document,
        el: &'a Element,
        path: &mut Vec<usize>,
        el_path: &mut Vec<&'a Element>,
        parent: &ComputedStyle,
        visit: &mut dyn FnMut(&[usize], &Element, &ComputedStyle, &ComputedStyle),
    ) {
        el_path.push(el);
        let style = computed_style(doc, el_path, parent);
        if style.display != Display::None {
            visit(path, el, &style, parent);
            for (i, child) in el.children.iter().enumerate() {
                if let Node::Element(child_el) = child {
                    path.push(i);
                    walk(doc, child_el, path, el_path, &style, visit);
                    path.pop();
                }
            }
        }
        el_path.pop();
    }
    walk(
        doc,
        &doc.root,
        &mut Vec::new(),
        &mut Vec::new(),
        &ComputedStyle::default(),
        visit,
    );
}

/// The animatable property set the clock models, read off a
/// base computed style as interpolation-ready values. This is
/// both the transition before/after-change snapshot and the
/// keyframe endpoint-synthesis base. Properties the engine
/// does not model (transform, letter-spacing, ...) are
/// absent: their keyframes sample but never apply, and their
/// transitions never trigger (labeled in GAPS.md).
pub(crate) fn animatable_values(
    style: &ComputedStyle,
    parent: &ComputedStyle,
) -> Vec<(String, crate::css_anim::AnimValue)> {
    use crate::css_anim::AnimValue;
    let px = |v: f32| AnimValue::Dimension(v as f64, "px".into());
    let length_pct = |px_v: Option<f32>, pct: Option<f32>| match (px_v, pct) {
        (Some(a), Some(b)) => AnimValue::Raw(format!("calc({b}% + {a}px)")),
        (Some(a), None) => px(a),
        (None, Some(b)) => AnimValue::Dimension(b as f64, "%".into()),
        (None, None) => AnimValue::Raw("auto".into()),
    };
    let offset = |o: Option<Offset>| match o {
        Some(Offset::Px(v)) => px(v),
        Some(Offset::Pct(v)) => AnimValue::Dimension(v as f64, "%".into()),
        Some(Offset::Calc { px: a, pct: b }) => AnimValue::Raw(format!("calc({b}% + {a}px)")),
        None => AnimValue::Raw("auto".into()),
    };
    // Own opacity: the field is the inherited accumulation,
    // so divide the parent's share back out.
    let own_opacity = if parent.opacity > 0.0 {
        (style.opacity / parent.opacity).clamp(0.0, 1.0)
    } else {
        style.opacity
    };
    let mut out: Vec<(String, AnimValue)> = vec![
        ("opacity".into(), AnimValue::Number(own_opacity as f64)),
        ("color".into(), AnimValue::Color(style.color)),
        (
            "background-color".into(),
            AnimValue::Color(style.background.unwrap_or(CssColor {
                r: 0,
                g: 0,
                b: 0,
                a: 0,
            })),
        ),
        (
            "border-color".into(),
            AnimValue::Color(style.border_color.unwrap_or(style.color)),
        ),
        ("width".into(), length_pct(style.width, style.width_pct)),
        ("height".into(), length_pct(style.height, style.height_pct)),
        (
            "min-width".into(),
            style
                .min_width
                .map(px)
                .unwrap_or(AnimValue::Raw("auto".into())),
        ),
        (
            "min-height".into(),
            style
                .min_height
                .map(px)
                .unwrap_or(AnimValue::Raw("auto".into())),
        ),
        (
            "max-width".into(),
            style
                .max_width
                .map(px)
                .unwrap_or(AnimValue::Raw("none".into())),
        ),
        ("font-size".into(), px(style.font_size)),
        (
            "line-height".into(),
            AnimValue::Number(style.line_height as f64),
        ),
        ("border-width".into(), px(style.border_width)),
        ("row-gap".into(), px(style.gap_row)),
        ("column-gap".into(), px(style.gap_col)),
        (
            "flex-grow".into(),
            AnimValue::Number(style.flex_grow as f64),
        ),
        (
            "z-index".into(),
            style
                .z_index
                .map(|z| AnimValue::Number(z as f64))
                .unwrap_or(AnimValue::Raw("auto".into())),
        ),
        ("top".into(), offset(style.offsets[0])),
        ("right".into(), offset(style.offsets[1])),
        ("bottom".into(), offset(style.offsets[2])),
        ("left".into(), offset(style.offsets[3])),
    ];
    for (i, name) in ["margin-top", "margin-right", "margin-bottom", "margin-left"]
        .iter()
        .enumerate()
    {
        out.push((name.to_string(), px(style.margin[i])));
    }
    for (i, name) in [
        "padding-top",
        "padding-right",
        "padding-bottom",
        "padding-left",
    ]
    .iter()
    .enumerate()
    {
        out.push((name.to_string(), px(style.padding[i])));
    }
    out
}

/// Layer sampled animation/transition values over a base
/// computed style. Unknown/unmodeled properties are ignored
/// (they sampled, they just have no box to move yet).
/// Lengths accept px (and em/rem/% where the base semantics
/// resolve them); other units are ignored rather than
/// guessed.
pub(crate) fn apply_animated_values(
    style: &mut ComputedStyle,
    parent: &ComputedStyle,
    values: &[(String, crate::css_anim::AnimValue)],
) {
    use crate::css_anim::AnimValue;
    fn as_px(value: &AnimValue, font_size: f32) -> Option<f32> {
        match value {
            AnimValue::Number(n) if *n == 0.0 => Some(0.0),
            AnimValue::Dimension(n, unit) => match unit.as_str() {
                "px" => Some(*n as f32),
                "em" | "rem" => Some(*n as f32 * font_size),
                _ => None,
            },
            _ => None,
        }
    }
    fn as_offset(value: &AnimValue, font_size: f32) -> Option<Option<Offset>> {
        match value {
            AnimValue::Raw(s) if s.trim() == "auto" => Some(None),
            AnimValue::Dimension(n, unit) if unit == "%" => Some(Some(Offset::Pct(*n as f32))),
            other => as_px(other, font_size).map(|v| Some(Offset::Px(v))),
        }
    }
    for (property, value) in values {
        match property.as_str() {
            "opacity" => {
                let own = match value {
                    AnimValue::Number(n) => Some(*n as f32),
                    AnimValue::Dimension(n, unit) if unit == "%" => Some(*n as f32 / 100.0),
                    _ => None,
                };
                if let Some(own) = own.filter(|n| n.is_finite()) {
                    style.opacity = parent.opacity * own.clamp(0.0, 1.0);
                }
            }
            "color" => {
                if let AnimValue::Color(c) = value {
                    style.color = *c;
                }
            }
            "background-color" | "background" => {
                if let AnimValue::Color(c) = value {
                    style.background = (c.a > 0).then_some(*c);
                }
            }
            "border-color" => {
                if let AnimValue::Color(c) = value {
                    style.border_color = Some(*c);
                }
            }
            "width" | "height" => {
                let (px_field, pct_field) = if property == "width" {
                    (&mut style.width, &mut style.width_pct)
                } else {
                    (&mut style.height, &mut style.height_pct)
                };
                match value {
                    AnimValue::Raw(s) if s.trim() == "auto" => {
                        *px_field = None;
                        *pct_field = None;
                    }
                    AnimValue::Dimension(n, unit) if unit == "%" => {
                        *px_field = None;
                        *pct_field = Some((*n as f32).max(0.0));
                    }
                    other => {
                        if let Some(v) = as_px(other, style.font_size) {
                            *px_field = Some(v.max(0.0));
                            *pct_field = None;
                        }
                    }
                }
            }
            "min-width" | "min-height" | "max-width" => {
                let field = match property.as_str() {
                    "min-width" => &mut style.min_width,
                    "min-height" => &mut style.min_height,
                    _ => &mut style.max_width,
                };
                match value {
                    AnimValue::Raw(s) if matches!(s.trim(), "auto" | "none") => {
                        *field = None;
                    }
                    other => {
                        if let Some(v) = as_px(other, style.font_size) {
                            *field = Some(v.max(0.0));
                        }
                    }
                }
            }
            "margin" | "padding" => {
                if let Some(v) = as_px(value, style.font_size) {
                    let v = if property == "padding" { v.max(0.0) } else { v };
                    if property == "margin" {
                        style.margin = [v; 4];
                        style.margin_auto_lr = false;
                    } else {
                        style.padding = [v; 4];
                    }
                }
            }
            "margin-top" | "margin-right" | "margin-bottom" | "margin-left" => {
                let i = ["margin-top", "margin-right", "margin-bottom", "margin-left"]
                    .iter()
                    .position(|n| n == property)
                    .unwrap();
                if let Some(v) = as_px(value, style.font_size) {
                    style.margin[i] = v;
                    if i == 1 || i == 3 {
                        style.margin_auto_lr = false;
                    }
                }
            }
            "padding-top" | "padding-right" | "padding-bottom" | "padding-left" => {
                let i = [
                    "padding-top",
                    "padding-right",
                    "padding-bottom",
                    "padding-left",
                ]
                .iter()
                .position(|n| n == property)
                .unwrap();
                if let Some(v) = as_px(value, style.font_size) {
                    style.padding[i] = v.max(0.0);
                }
            }
            "top" | "right" | "bottom" | "left" => {
                let i = ["top", "right", "bottom", "left"]
                    .iter()
                    .position(|n| n == property)
                    .unwrap();
                if let Some(offset) = as_offset(value, style.font_size) {
                    style.offsets[i] = offset;
                }
            }
            "font-size" => {
                let size = match value {
                    AnimValue::Dimension(n, unit) if unit == "%" => {
                        Some(parent.font_size * *n as f32 / 100.0)
                    }
                    other => as_px(other, parent.font_size),
                };
                if let Some(size) = size.filter(|n| n.is_finite()) {
                    style.font_size = size.clamp(1.0, 512.0);
                }
            }
            "line-height" => match value {
                AnimValue::Number(n) => {
                    style.line_height = (*n as f32).clamp(0.1, 10.0);
                }
                other => {
                    if let Some(v) = as_px(other, style.font_size) {
                        if style.font_size > 0.0 {
                            style.line_height = (v / style.font_size).clamp(0.1, 10.0);
                        }
                    }
                }
            },
            "border-width"
            | "border-top-width"
            | "border-right-width"
            | "border-bottom-width"
            | "border-left-width" => {
                if let Some(v) = as_px(value, style.font_size) {
                    style.border_width = v.max(0.0);
                }
            }
            "gap" => {
                if let Some(v) = as_px(value, style.font_size) {
                    style.gap_row = v.max(0.0);
                    style.gap_col = v.max(0.0);
                }
            }
            "row-gap" => {
                if let Some(v) = as_px(value, style.font_size) {
                    style.gap_row = v.max(0.0);
                }
            }
            "column-gap" => {
                if let Some(v) = as_px(value, style.font_size) {
                    style.gap_col = v.max(0.0);
                }
            }
            "flex-grow" => {
                if let AnimValue::Number(n) = value {
                    style.flex_grow = (*n as f32).max(0.0);
                }
            }
            "z-index" => match value {
                AnimValue::Number(n) => style.z_index = Some(n.round() as i32),
                AnimValue::Raw(s) if s.trim() == "auto" => style.z_index = None,
                _ => {}
            },
            "visibility" => {
                // This engine maps visibility:hidden to
                // display:none in the cascade; the animated
                // flip to hidden applies the same way. A flip
                // back to visible relies on the base style
                // being visible (the common keyframe pattern).
                if let AnimValue::Raw(s) = value {
                    if s.trim() == "hidden" {
                        style.display = Display::None;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Computed style + resolved text for an element's
/// `::before`/`::after` generated box, when a matching rule
/// sets a usable `content` (quoted strings and `attr()`
/// concatenated; `none`/`normal`/empty-with-no-string and
/// `display: none` generate no box). Counters, `url()` and
/// quote keywords are not modeled and contribute nothing.
/// Computed style of a `::before`/`::after` pseudo box:
/// inherited properties from the originating element, then
/// matching pseudo rules in cascade tiers (normal, then
/// `!important`; specificity/order inside each). Reported
/// whether or not `content` generates a box.
fn pseudo_style(
    doc: &Document,
    path: &[&Element],
    element_style: &ComputedStyle,
    which: &PseudoClass,
) -> ComputedStyle {
    let mut style = ComputedStyle {
        color: element_style.color,
        opacity: element_style.opacity,
        text_transform: element_style.text_transform,
        font_size: element_style.font_size,
        font_family: element_style.font_family.clone(),
        bold: element_style.bold,
        italic: element_style.italic,
        align: element_style.align,
        line_height: element_style.line_height,
        monospace: element_style.monospace,
        custom_properties: element_style.custom_properties.clone(),
        visibility_hidden: element_style.visibility_hidden,
        ..ComputedStyle::default()
    };
    let mut matched: Vec<((u32, u32, u32), usize, &StyleRule)> = Vec::new();
    let mut order = 0usize;
    for sheet in &doc.stylesheets {
        for rule in &sheet.rules {
            let media_ok = rule
                .media
                .as_ref()
                .is_none_or(|media| media.matches(&doc.media_env));
            if media_ok
                && rule.selector.pseudo_element().as_ref() == Some(which)
                && rule.selector.matches(path)
            {
                matched.push((rule.selector.specificity, order, rule));
            }
            order += 1;
        }
    }
    let decls = cascade_ordered_declarations(doc, &matched, &[]);
    apply_declarations(&mut style, &decls, &element_style.custom_properties);
    style
}

fn pseudo_content(
    doc: &Document,
    path: &[&Element],
    element_style: &ComputedStyle,
    which: &PseudoClass,
) -> Option<(String, ComputedStyle)> {
    let el = path.last().unwrap();
    let style = pseudo_style(doc, path, element_style, which);
    if style.display == Display::None {
        return None;
    }
    let raw = style.content.clone()?;
    let text = resolve_content(&raw, el)?;
    if text.is_empty() {
        return None;
    }
    Some((text, style))
}

fn resolve_content(raw: &str, el: &Element) -> Option<String> {
    let mut out = String::new();
    let mut rest = raw.trim();
    if matches!(rest, "none" | "normal") {
        return None;
    }
    let mut saw_string = false;
    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
            let after = &rest[quote.len_utf8()..];
            let mut value = String::new();
            let mut chars = after.char_indices();
            let mut consumed = None;
            while let Some((i, c)) = chars.next() {
                if c == '\\' {
                    if let Some((_, escaped)) = chars.next() {
                        value.push(escaped);
                    }
                } else if c == quote {
                    consumed = Some(i + quote.len_utf8());
                    break;
                } else {
                    value.push(c);
                }
            }
            let consumed = consumed?;
            saw_string = true;
            out.push_str(&value);
            rest = &after[consumed..];
        } else if let Some(after) = rest.strip_prefix("attr(") {
            let close = after.find(')')?;
            let name = after[..close].trim().to_ascii_lowercase();
            if let Some(value) = el.attr(&name) {
                out.push_str(value);
            }
            saw_string = true;
            rest = &after[close + 1..];
        } else {
            // Unsupported token (counter(), url(), quotes...):
            // skip one token, contribute nothing.
            let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
            // A function token may contain spaces; skip to ')'.
            let end = if rest[..end].contains('(') {
                rest.find(')').map(|i| i + 1).unwrap_or(rest.len())
            } else {
                end
            };
            rest = &rest[end..];
        }
    }
    if saw_string {
        Some(out)
    } else {
        None
    }
}

// ------------------------------------------------------------------ layout

/// Kind of form control, with the data the shell needs to draw
/// and interact with it.
#[derive(Clone, Debug, PartialEq)]
pub enum ControlKind {
    Text {
        password: bool,
        placeholder: String,
    },
    TextArea {
        placeholder: String,
        rows: usize,
    },
    Select {
        options: Vec<SelectOptionHit>,
        /// Index of the first selected option.
        selected: usize,
        multiple: bool,
    },
    Checkbox,
    Radio,
    Range {
        min: f32,
        max: f32,
        step: f32,
    },
    Progress {
        max: f32,
    },
    Meter {
        min: f32,
        max: f32,
    },
    Button {
        submit: bool,
        reset: bool,
        /// `<input type=image>`: a submit button that reports
        /// click coordinates (see forms::ControlKind::Image).
        image: bool,
    },
    File {
        /// `accept` attribute, verbatim (picker filter).
        accept: String,
        multiple: bool,
    },
    Color,
}

impl ControlKind {
    pub fn is_text_entry(&self) -> bool {
        matches!(
            self,
            ControlKind::Text { .. } | ControlKind::TextArea { .. }
        )
    }
}

/// One `<option>` as the shell needs it: submission value is
/// distinct from the visible label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectOptionHit {
    pub value: String,
    pub label: String,
    pub disabled: bool,
    pub selected: bool,
}

/// Form owner for a control: the ancestor `<form>`, or the form
/// named by `form=` wherever the control sits. `index` is the
/// form's position in `Document::forms()` order, so the shell
/// can submit through the forms backend (hidden fields,
/// enctype, validation) instead of rebuilding entries itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormInfo {
    pub index: usize,
    pub id: String,
    pub action: Option<String>,
    pub method: String,
    pub enctype: String,
    pub novalidate: bool,
}

/// Hit box + identity for one laid-out form control.
#[derive(Clone, Debug, PartialEq)]
pub struct ControlHit {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    /// Stable per-document key (element index + name) for FormState.
    pub key: String,
    pub name: String,
    pub kind: ControlKind,
    pub value: String,
    pub checked: bool,
    pub disabled: bool,
    pub readonly: bool,
    pub maxlength: Option<usize>,
    pub form: Option<FormInfo>,
    /// Child-index path of the control element in the DOM
    /// (JS event dispatch target; empty for synthetic hits).
    pub path: Vec<usize>,
    /// Stacking key (see Paint::z); hit tests run topmost first.
    pub z: i32,
}

impl ControlHit {
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

/// Caller-held form widget state, keyed by [`ControlHit::key`].
/// The engine reads defaults from the DOM and overrides from
/// here, so the shell can toggle/type/cycle and simply relayout.
#[derive(Clone, Debug, Default)]
pub struct FormState {
    pub values: HashMap<String, String>,
    pub checked: HashMap<String, bool>,
    pub focused: Option<String>,
}

impl FormState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_value(&mut self, key: &str, value: impl Into<String>) {
        self.values.insert(key.to_string(), value.into());
    }
    pub fn set_checked(&mut self, key: &str, checked: bool) {
        self.checked.insert(key.to_string(), checked);
    }
    pub fn clear(&mut self) {
        self.values.clear();
        self.checked.clear();
        self.focused = None;
    }
    pub fn is_empty(&self) -> bool {
        self.values.is_empty() && self.checked.is_empty()
    }
}

/// Caller-held scroll offsets for `overflow:auto/scroll`
/// boxes, keyed by [`ScrollBox::key`] (stable per document:
/// tag + document-order index + id). Offsets are in the same
/// zoomed document px as the display list. The engine clamps
/// each offset to the box's scrollable range at layout time,
/// so callers may store raw wheel/drag results; the applied
/// (clamped) offset is reported back on [`ScrollBox`].
/// `overflow:hidden`/`clip` boxes never read this state.
#[derive(Clone, Debug, Default)]
pub struct ScrollState {
    offsets: HashMap<String, (f32, f32)>,
}

impl ScrollState {
    pub fn new() -> Self {
        Self::default()
    }
    /// Stored (unclamped) offset for a box key; (0, 0) if none.
    pub fn get(&self, key: &str) -> (f32, f32) {
        self.offsets.get(key).copied().unwrap_or((0.0, 0.0))
    }
    pub fn set(&mut self, key: &str, x: f32, y: f32) {
        self.offsets
            .insert(key.to_string(), (x.max(0.0), y.max(0.0)));
    }
    /// Add a wheel/drag delta, clamped to the given maxima.
    /// Returns the new stored offset.
    pub fn scroll_by(&mut self, key: &str, dx: f32, dy: f32, max_x: f32, max_y: f32) -> (f32, f32) {
        let (x, y) = self.get(key);
        let next = (
            (x + dx).clamp(0.0, max_x.max(0.0)),
            (y + dy).clamp(0.0, max_y.max(0.0)),
        );
        self.offsets.insert(key.to_string(), next);
        next
    }
    pub fn clear(&mut self) {
        self.offsets.clear();
    }
    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }
}

/// Overlay scrollbar thickness in zoomed px (the track strip
/// painted over the padding-box edge, Windows 11 / macOS
/// overlay style; it takes no layout space, so `auto` never
/// reflows content when a bar appears).
pub const SCROLLBAR_W: f32 = 14.0;
/// Minimum thumb length in zoomed px, so very long content
/// still leaves a grabbable thumb.
pub const SCROLLBAR_MIN_THUMB: f32 = 24.0;

/// Thumb (start, length) along a track of `track_len` for a
/// viewport of `viewport_len` over content of `content_len`
/// scrolled by `offset`. All in the same px space. The thumb
/// length is the visible fraction of the track, floored at
/// [`SCROLLBAR_MIN_THUMB`] (or the whole track when shorter);
/// the start maps the offset linearly over the free track.
pub fn scrollbar_thumb(
    track_len: f32,
    viewport_len: f32,
    content_len: f32,
    offset: f32,
) -> (f32, f32) {
    let track = track_len.max(0.0);
    if track == 0.0 || content_len <= viewport_len || content_len <= 0.0 {
        return (0.0, track);
    }
    let len = (track * viewport_len / content_len)
        .max(SCROLLBAR_MIN_THUMB.min(track))
        .min(track);
    let max_offset = content_len - viewport_len;
    let frac = (offset / max_offset).clamp(0.0, 1.0);
    ((track - len) * frac, len)
}

/// Inverse of [`scrollbar_thumb`]: the scroll offset for a
/// thumb whose start sits `thumb_start` px into the track
/// (thumb dragging). Clamped to the scrollable range.
pub fn scrollbar_offset_for_thumb(
    track_len: f32,
    viewport_len: f32,
    content_len: f32,
    thumb_start: f32,
) -> f32 {
    let max_offset = (content_len - viewport_len).max(0.0);
    if max_offset == 0.0 {
        return 0.0;
    }
    let (_, len) = scrollbar_thumb(track_len, viewport_len, content_len, 0.0);
    let free = (track_len - len).max(0.0);
    if free == 0.0 {
        return 0.0;
    }
    (thumb_start / free).clamp(0.0, 1.0) * max_offset
}

/// Which part of a scrollbar a point hit. Track hits page
/// toward the click; thumb hits start a drag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollbarHit {
    VerticalThumb,
    VerticalTrackBefore,
    VerticalTrackAfter,
    HorizontalThumb,
    HorizontalTrackBefore,
    HorizontalTrackAfter,
}

impl ScrollbarHit {
    pub fn is_vertical(self) -> bool {
        matches!(
            self,
            ScrollbarHit::VerticalThumb
                | ScrollbarHit::VerticalTrackBefore
                | ScrollbarHit::VerticalTrackAfter
        )
    }
}

/// One laid-out `overflow:auto/scroll` box: its padding box
/// (the scroll viewport), the scrollable content extent, the
/// applied offset, and scrollbar geometry for the shell to
/// paint and hit-test. All coordinates are zoomed document px,
/// the display-list space. Content was already translated by
/// (`scroll_x`, `scroll_y`) and clipped to the padding box
/// during layout; the shell only paints the bars.
#[derive(Clone, Debug, PartialEq)]
pub struct ScrollBox {
    /// Stable per-document key for [`ScrollState`].
    pub key: String,
    /// Child-index DOM path of the scrolling element (the JS
    /// realm's element addressing), so the shell can sync
    /// `el.scrollTop`/`scrollHeight` and route programmatic
    /// element scrolls back to this box. Empty only if layout
    /// could not address the element (never in practice).
    pub path: Vec<usize>,
    /// Padding box (scroll viewport).
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    /// Scrollable content extent from the padding-box origin,
    /// at least the viewport size on each axis.
    pub content_w: f32,
    pub content_h: f32,
    /// Applied (clamped) offset the content was translated by.
    pub scroll_x: f32,
    pub scroll_y: f32,
    /// Effective overflow per axis (visible partner of a
    /// scrollable axis already computed to `auto`).
    pub overflow_x: Overflow,
    pub overflow_y: Overflow,
    /// Stacking key, like [`Paint::z`]; hit tests run topmost
    /// (largest z, then latest) first.
    pub z: i32,
    /// Ancestor overflow clip, if any: the part of this box
    /// that actually paints / can be hit.
    pub clip: Option<ClipRect>,
    /// Inner (padding-box) corner radii from the box's
    /// `border-radius`, zoomed px: scrollbar tracks/thumbs
    /// paint inside this curve and corner cutouts do not hit.
    pub radii: CornerRadii,
}

impl ScrollBox {
    pub fn max_x(&self) -> f32 {
        (self.content_w - self.w).max(0.0)
    }
    pub fn max_y(&self) -> f32 {
        (self.content_h - self.h).max(0.0)
    }
    /// `scroll` always shows its bar; `auto` only on overflow.
    pub fn shows_vbar(&self) -> bool {
        self.overflow_y == Overflow::Scroll
            || (self.overflow_y == Overflow::Auto && self.max_y() > 0.0)
    }
    pub fn shows_hbar(&self) -> bool {
        self.overflow_x == Overflow::Scroll
            || (self.overflow_x == Overflow::Auto && self.max_x() > 0.0)
    }
    pub fn contains(&self, px: f32, py: f32) -> bool {
        if !self.radii.contains(self.x, self.y, self.w, self.h, px, py) {
            return false;
        }
        match self.clip {
            Some(c) => c.contains(px, py),
            None => true,
        }
    }
    /// Vertical track strip at the padding box's right edge,
    /// shortened by the horizontal bar when both show.
    pub fn vbar_track(&self) -> Option<ClipRect> {
        if !self.shows_vbar() {
            return None;
        }
        let corner = if self.shows_hbar() { SCROLLBAR_W } else { 0.0 };
        Some(ClipRect::new(
            self.x + self.w - SCROLLBAR_W,
            self.y,
            SCROLLBAR_W,
            (self.h - corner).max(0.0),
        ))
    }
    /// Horizontal track strip at the padding box's bottom edge.
    pub fn hbar_track(&self) -> Option<ClipRect> {
        if !self.shows_hbar() {
            return None;
        }
        let corner = if self.shows_vbar() { SCROLLBAR_W } else { 0.0 };
        Some(ClipRect::new(
            self.x,
            self.y + self.h - SCROLLBAR_W,
            (self.w - corner).max(0.0),
            SCROLLBAR_W,
        ))
    }
    pub fn vbar_thumb(&self) -> Option<ClipRect> {
        let track = self.vbar_track()?;
        let (start, len) = scrollbar_thumb(track.h, self.h, self.content_h, self.scroll_y);
        Some(ClipRect::new(track.x, track.y + start, track.w, len))
    }
    pub fn hbar_thumb(&self) -> Option<ClipRect> {
        let track = self.hbar_track()?;
        let (start, len) = scrollbar_thumb(track.w, self.w, self.content_w, self.scroll_x);
        Some(ClipRect::new(track.x + start, track.y, len, track.h))
    }
    /// Scrollbar part under a point, if any. Points clipped
    /// away by an ancestor overflow box do not hit.
    pub fn scrollbar_hit(&self, px: f32, py: f32) -> Option<ScrollbarHit> {
        if !self.contains(px, py) {
            return None;
        }
        let in_rect = |r: ClipRect| px >= r.x && px < r.right() && py >= r.y && py < r.bottom();
        if let (Some(track), Some(thumb)) = (self.vbar_track(), self.vbar_thumb()) {
            if in_rect(track) {
                return Some(if in_rect(thumb) {
                    ScrollbarHit::VerticalThumb
                } else if py < thumb.y {
                    ScrollbarHit::VerticalTrackBefore
                } else {
                    ScrollbarHit::VerticalTrackAfter
                });
            }
        }
        if let (Some(track), Some(thumb)) = (self.hbar_track(), self.hbar_thumb()) {
            if in_rect(track) {
                return Some(if in_rect(thumb) {
                    ScrollbarHit::HorizontalThumb
                } else if px < thumb.x {
                    ScrollbarHit::HorizontalTrackBefore
                } else {
                    ScrollbarHit::HorizontalTrackAfter
                });
            }
        }
        None
    }
    /// Copy shifted by (dx, dy): the shell stores screen-space
    /// boxes from the last draw for wheel/drag routing.
    pub fn translated(&self, dx: f32, dy: f32) -> ScrollBox {
        let mut out = self.clone();
        out.x += dx;
        out.y += dy;
        if let Some(clip) = &mut out.clip {
            clip.shift(dx, dy);
        }
        out
    }
}

/// Paint-time clip rectangle in zoomed document coordinates
/// (the same space as the `Paint` item carrying it): the
/// intersection of every ancestor overflow box's padding box.
/// Carried per item rather than as ClipPush/ClipPop display
/// items because layout stable-sorts paint by stacking key,
/// which would reorder push/pop away from the items they
/// bracket. The shell rasterizes each item under this clip,
/// so backgrounds, borders, text glyphs, images, and form
/// controls all crop (never squash) at the padding edge.
/// When an ancestor has `border-radius`, its clip is the
/// rounded padding-box shape: the rect fields stay the
/// bounding intersection (culling, hit shrinking, scroll
/// extents) and `shapes` carries up to
/// [`MAX_ROUNDED_CLIPS`] rounded shapes the shell also cuts
/// by, innermost first. Deeper rounded nesting than the cap
/// keeps the rect clip for the outer boxes (labeled limit).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClipRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub shapes: [Option<RoundedClip>; MAX_ROUNDED_CLIPS],
}

/// Rounded shapes one clip can carry (see [`ClipRect`]).
pub const MAX_ROUNDED_CLIPS: usize = 4;

/// One ancestor's rounded overflow clip: its padding box
/// with inner corner radii, in zoomed document px.
/// `clip_x`/`clip_y` are false for one-axis clipping
/// (`overflow-x: clip`, `overflow-y: visible`): the curve
/// then cuts only where the point is inside the box on the
/// visible axis too.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RoundedClip {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub radii: CornerRadii,
    pub clip_x: bool,
    pub clip_y: bool,
}

impl RoundedClip {
    pub fn contains(&self, px: f32, py: f32) -> bool {
        let inside_x = px >= self.x && px < self.x + self.w;
        let inside_y = py >= self.y && py < self.y + self.h;
        if self.clip_x && !inside_x || self.clip_y && !inside_y {
            return false;
        }
        if !inside_x || !inside_y {
            // Past the box on a visible axis: no cut.
            return true;
        }
        self.radii.contains(self.x, self.y, self.w, self.h, px, py)
    }
    fn shift(&mut self, dx: f32, dy: f32) {
        self.x += dx;
        self.y += dy;
    }
}

impl ClipRect {
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> ClipRect {
        ClipRect {
            x,
            y,
            w,
            h,
            shapes: [None; MAX_ROUNDED_CLIPS],
        }
    }
    pub fn right(&self) -> f32 {
        self.x + self.w
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }
    pub fn is_rounded(&self) -> bool {
        self.shapes.iter().any(Option::is_some)
    }
    pub fn rounded_shapes(&self) -> impl Iterator<Item = &RoundedClip> {
        self.shapes.iter().filter_map(Option::as_ref)
    }
    /// This clip with one more rounded shape intersected in
    /// (dropped when the cap is full or already present).
    pub fn with_shape(mut self, shape: RoundedClip) -> ClipRect {
        if shape.radii.is_zero() || self.shapes.contains(&Some(shape)) {
            return self;
        }
        if let Some(slot) = self.shapes.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(shape);
        }
        self
    }
    /// Point containment: bounding rect plus every rounded
    /// shape's corner cutouts.
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x
            && px < self.right()
            && py >= self.y
            && py < self.bottom()
            && self.rounded_shapes().all(|shape| shape.contains(px, py))
    }
    pub fn shift(&mut self, dx: f32, dy: f32) {
        self.x += dx;
        self.y += dy;
        for shape in self.shapes.iter_mut().flatten() {
            shape.shift(dx, dy);
        }
    }
    /// Intersection; an empty result keeps zero width/height
    /// at the clamped origin so nothing paints. Rounded
    /// shapes from both sides carry over (innermost -- this
    /// clip's -- first).
    pub fn intersect(&self, other: ClipRect) -> ClipRect {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let mut out = ClipRect::new(
            x,
            y,
            (self.right().min(other.right()) - x).max(0.0),
            (self.bottom().min(other.bottom()) - y).max(0.0),
        );
        for shape in self.rounded_shapes().chain(other.rounded_shapes()) {
            out = out.with_shape(*shape);
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Paint {
    Fill {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        color: CssColor,
        /// Per-corner radii when this fill is a box background
        /// with `border-radius` (zoomed px); zero for plain
        /// rectangular fills.
        radii: CornerRadii,
        /// Stacking key: layout stable-sorts paint by this, so
        /// floats/positioned boxes layer over in-flow content
        /// and z-index orders positioned siblings. Approximates
        /// CSS painting order (see WEBFONTS.md sibling notes in
        /// engine docs); 0 = ordinary in-flow fill.
        z: i32,
        /// Ancestor overflow clip, if any (see [`ClipRect`]).
        clip: Option<ClipRect>,
    },
    /// Border ring of a box with `border-radius`: the area
    /// between the outer curve (`radii`) and the inner curve
    /// shrunk by `width`. Square-corner borders keep the
    /// older four-strip `Fill` painting.
    Border {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        width: f32,
        color: CssColor,
        radii: CornerRadii,
        z: i32,
        clip: Option<ClipRect>,
    },
    Text {
        x: f32,
        /// Baseline.
        y: f32,
        text: String,
        size: f32,
        color: CssColor,
        bold: bool,
        italic: bool,
        underline: bool,
        monospace: bool,
        /// Authored `font-family` stack for this run.
        font_family: Vec<String>,
        /// Index into `Document::webfonts` when a loaded
        /// webfont serves this run (layout measured with it;
        /// the shell rasterizes with the same face, falling
        /// back per-codepoint for uncovered glyphs).
        webfont: Option<usize>,
        link: Option<String>,
        z: i32,
        /// Ancestor overflow clip, if any (see [`ClipRect`]).
        clip: Option<ClipRect>,
    },
    /// Decoded image (or alt placeholder when `image` is None).
    Image {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        alt: String,
        image: Option<Arc<render::Image>>,
        z: i32,
        /// Ancestor overflow clip, if any (see [`ClipRect`]).
        clip: Option<ClipRect>,
    },
    /// Form widget. The shell draws chrome + label/value and
    /// registers the matching [`ControlHit`] for interaction.
    Control {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        kind: ControlKind,
        label: String,
        value: String,
        checked: bool,
        disabled: bool,
        focused: bool,
        z: i32,
        /// Ancestor overflow clip, if any (see [`ClipRect`]).
        clip: Option<ClipRect>,
    },
}

impl Paint {
    pub fn clip(&self) -> Option<ClipRect> {
        match self {
            Paint::Fill { clip, .. }
            | Paint::Border { clip, .. }
            | Paint::Text { clip, .. }
            | Paint::Image { clip, .. }
            | Paint::Control { clip, .. } => *clip,
        }
    }
    fn clip_mut(&mut self) -> &mut Option<ClipRect> {
        match self {
            Paint::Fill { clip, .. }
            | Paint::Border { clip, .. }
            | Paint::Text { clip, .. }
            | Paint::Image { clip, .. }
            | Paint::Control { clip, .. } => clip,
        }
    }
    pub fn z(&self) -> i32 {
        match self {
            Paint::Fill { z, .. }
            | Paint::Border { z, .. }
            | Paint::Text { z, .. }
            | Paint::Image { z, .. }
            | Paint::Control { z, .. } => *z,
        }
    }
}

/// Painted bounds of one display item in zoomed document
/// px. Text width uses the approximate measure; block
/// backgrounds/borders (the usual extent) are exact.
fn paint_bounds(item: &Paint) -> ClipRect {
    match item {
        Paint::Fill { x, y, w, h, .. }
        | Paint::Border { x, y, w, h, .. }
        | Paint::Image { x, y, w, h, .. }
        | Paint::Control { x, y, w, h, .. } => ClipRect::new(*x, *y, *w, *h),
        Paint::Text {
            x,
            y,
            text,
            size,
            bold,
            ..
        } => ClipRect::new(
            *x,
            y - size,
            approx_measure(text, *size, *bold, None),
            size * 1.35,
        ),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LinkHit {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub url: String,
    /// `download` attribute value when present (empty string =
    /// attribute present with no suggested name).
    pub download: Option<String>,
    /// Per-anchor referrer policy (`rel="noreferrer"` /
    /// `referrerpolicy`); `None` inherits the document's.
    pub referrer_policy: Option<ReferrerPolicy>,
    /// Child-index path of the anchor element in the DOM
    /// (JS event dispatch target).
    pub path: Vec<usize>,
    pub z: i32,
}

/// Link context carried through inline collection.
#[derive(Clone, Debug)]
struct LinkInfo {
    url: String,
    download: Option<String>,
    referrer_policy: Option<ReferrerPolicy>,
    path: Vec<usize>,
}

impl LinkHit {
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

#[derive(Clone, Debug, Default)]
pub struct Layout {
    pub items: Vec<Paint>,
    pub links: Vec<LinkHit>,
    pub controls: Vec<ControlHit>,
    /// `overflow:auto/scroll` boxes with scrollbar geometry,
    /// sorted by stacking key like paint.
    pub scroll_boxes: Vec<ScrollBox>,
    /// Scrollable content height in zoomed document px (the
    /// full extent, even when the viewport axis is `hidden`
    /// and the shell must not scroll to it).
    pub height: f32,
    /// Scrollable content width in zoomed document px: the
    /// rightmost painted edge (ancestor-clipped paint counts
    /// only where it paints), at least the viewport width.
    /// Wide content past the viewport is reachable by
    /// horizontal page scroll when the viewport x axis is
    /// user-scrollable.
    pub width: f32,
    /// Used viewport overflow per axis after root/body
    /// propagation (see [`propagate_root_overflow`]): never
    /// `visible`/`clip` -- those interpret as `auto`/`hidden`
    /// on the viewport. `hidden` locks that axis (no bar, no
    /// wheel/keyboard scroll, paint clipped to the viewport
    /// in the display list); `scroll` always shows its bar;
    /// `auto` shows it only when content overflows.
    pub viewport_overflow_x: Overflow,
    pub viewport_overflow_y: Overflow,
    /// Which element supplied the viewport overflow.
    pub viewport_overflow_source: ViewportOverflowSource,
    /// Body background if the page set one.
    pub background: Option<CssColor>,
    /// Corner radii (zoomed px) for the viewport clip when
    /// the element whose overflow propagated to the viewport
    /// has `border-radius` and a viewport axis is `hidden`:
    /// page paint and the canvas background round to this
    /// curve. Zero otherwise.
    pub viewport_radii: CornerRadii,
    /// Fragment targets: element `id` (and `<a name>`) to its
    /// zoomed y offset, first in document order wins. The shell
    /// scrolls here for `#fragment` navigation.
    pub anchors: Vec<(String, f32)>,
    /// Border-box top (zoomed document px) by child-index DOM
    /// path, for `scrollIntoView` on elements without an id.
    /// Block boxes and inline-flow elements are recorded;
    /// first layout of a path wins.
    pub element_offsets: Vec<(Vec<usize>, f32)>,
}

impl Layout {
    /// How far the page may scroll horizontally in a viewport
    /// of `viewport_w` zoomed px: zero unless the viewport x
    /// axis is user-scrollable (`auto|scroll` after
    /// propagation), so `html/body { overflow-x: hidden }`
    /// (or `clip`, interpreted as `hidden`) really locks it.
    pub fn max_scroll_x(&self, viewport_w: f32) -> f32 {
        if self.viewport_overflow_x.is_user_scrollable() {
            (self.width - viewport_w).max(0.0)
        } else {
            0.0
        }
    }
    /// Vertical twin of [`Layout::max_scroll_x`].
    pub fn max_scroll_y(&self, viewport_h: f32) -> f32 {
        if self.viewport_overflow_y.is_user_scrollable() {
            (self.height - viewport_h).max(0.0)
        } else {
            0.0
        }
    }
    /// Viewport vertical bar: `scroll` always, `auto` only
    /// when the content overflows, `hidden` never.
    pub fn shows_viewport_vbar(&self, viewport_h: f32) -> bool {
        self.viewport_overflow_y == Overflow::Scroll
            || (self.viewport_overflow_y == Overflow::Auto && self.height > viewport_h)
    }
    /// Viewport horizontal bar, same rule as the vertical.
    pub fn shows_viewport_hbar(&self, viewport_w: f32) -> bool {
        self.viewport_overflow_x == Overflow::Scroll
            || (self.viewport_overflow_x == Overflow::Auto && self.width > viewport_w)
    }
    pub fn control_at(&self, x: f32, y: f32) -> Option<&ControlHit> {
        self.controls.iter().rev().find(|c| c.contains(x, y))
    }
    /// The scroll box for the element at a child-index DOM
    /// path, if that element is a user-scrollable box in this
    /// layout (JS `el.scrollTop` sync / programmatic scroll).
    pub fn scroll_box_for_path(&self, path: &[usize]) -> Option<&ScrollBox> {
        self.scroll_boxes.iter().find(|b| b.path.as_slice() == path)
    }
    /// Topmost scroll box under a point (wheel routing):
    /// innermost/latest wins among stacked boxes.
    pub fn scroll_box_at(&self, x: f32, y: f32) -> Option<&ScrollBox> {
        self.scroll_boxes.iter().rev().find(|b| b.contains(x, y))
    }
    /// Topmost scrollbar part under a point (thumb drag /
    /// track paging), with its box.
    pub fn scrollbar_at(&self, x: f32, y: f32) -> Option<(&ScrollBox, ScrollbarHit)> {
        self.scroll_boxes
            .iter()
            .rev()
            .find_map(|b| b.scrollbar_hit(x, y).map(|hit| (b, hit)))
    }
    pub fn link_at(&self, x: f32, y: f32) -> Option<&str> {
        self.links
            .iter()
            .rev()
            .find(|l| l.contains(x, y))
            .map(|l| l.url.as_str())
    }
    /// Zoomed y offset for a `#fragment` target (the fragment
    /// may be percent-encoded), if the page has that anchor.
    /// Zoomed y offset of the element at a child-index DOM
    /// path (`scrollIntoView` target), if it was laid out.
    pub fn element_y(&self, path: &[usize]) -> Option<f32> {
        self.element_offsets
            .iter()
            .find(|(p, _)| p.as_slice() == path)
            .map(|(_, y)| *y)
    }
    pub fn anchor_y(&self, fragment: &str) -> Option<f32> {
        let decoded = String::from_utf8_lossy(&percent_decode_bytes(fragment)).into_owned();
        self.anchors
            .iter()
            .find(|(name, _)| *name == decoded || *name == fragment)
            .map(|(_, y)| *y)
    }
    pub fn text_runs(&self) -> Vec<&str> {
        self.items
            .iter()
            .filter_map(|p| match p {
                Paint::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }
}

/// Measure callback: (text, font size px, bold, webfont) ->
/// width px. When a loaded webfont serves the run the engine
/// passes it so layout measures with the same face paint will
/// rasterize; the GUI applies its text-density scaling inside
/// the callback either way. Tests pass approx_measure.
pub type Measure<'a> = &'a dyn Fn(&str, f32, bool, Option<&crabby_text::Font>) -> f32;

pub fn approx_measure(
    text: &str,
    size: f32,
    bold: bool,
    webfont: Option<&crabby_text::Font>,
) -> f32 {
    match webfont {
        Some(font) => font.measure(text, size),
        None => text.chars().count() as f32 * size * if bold { 0.58 } else { 0.54 },
    }
}

/// Atomic inline box: image or form control with a preferred
/// size (clamped to the line width during inline layout).
#[derive(Clone)]
struct Atomic {
    w: f32,
    h: f32,
    /// Element `border-radius`: replaced/control content
    /// clips to the curve even with visible overflow (the
    /// avatar-image case). Resolved against the placed size
    /// at emit time; block-level atomics re-resolve against
    /// the border box in `layout_block_inner`.
    radius: BorderRadius,
    kind: AtomicKind,
}

#[derive(Clone)]
enum AtomicKind {
    Image {
        alt: String,
        image: Option<Arc<render::Image>>,
    },
    Control {
        hit: ControlHit,
        label: String,
        focused: bool,
    },
}

struct InlineWord {
    text: String,
    style: ComputedStyle,
    link: Option<LinkInfo>,
    atomic: Option<Atomic>,
    /// `display: inline-block` box, pre-laid-out at the
    /// origin during collection (its size must be known for
    /// line breaking) and shifted into place by
    /// `layout_inline`. The slice marks bracket everything it
    /// emitted -- paint, links, controls, nested scroll
    /// boxes -- and the anchor range its subtree recorded.
    inline_block: Option<InlineBlockBox>,
}

struct InlineBlockBox {
    /// Margin-box size in unzoomed px.
    w: f32,
    h: f32,
    marks: (usize, usize, usize, usize),
    end: (usize, usize, usize, usize),
    anchors: (usize, usize),
}

/// A placed float's margin box, in unzoomed document coords.
/// Line boxes shorten around these; `clear` drops below them.
#[derive(Clone, Copy)]
struct FloatBox {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    side: FloatSide,
}

/// An absolutely-positioned (or fixed) element waiting for its
/// containing block's final height. Elements are referenced by
/// document-order index so no lifetimes leak into the queue.
struct Deferred {
    index: usize,
    path: Vec<usize>,
    parent: ComputedStyle,
    static_x: f32,
    static_y: f32,
    static_w: f32,
}

/// One containing block for abspos descendants: the padding box
/// of a positioned ancestor, or the initial containing block
/// (root frame, viewport-sized) at the bottom of the stack.
/// Layout/paint containment boxes are also containing blocks,
/// for fixed descendants too (`fixed_cb`); a merely positioned
/// ancestor is not, so fixed boxes skip past it to the nearest
/// containment box or the viewport.
struct CbFrame {
    x: f32,
    y: f32,
    w: f32,
    deferred: Vec<Deferred>,
    /// This frame captures `position: fixed` descendants
    /// (root viewport frame, or a layout/paint containment
    /// box).
    fixed_cb: bool,
    /// The root frame: fixed boxes resolve against the
    /// viewport, not the frame's own origin/size.
    is_viewport: bool,
}

struct Ctx<'a> {
    doc: &'a Document,
    measure: Measure<'a>,
    zoom: f32,
    items: Vec<Paint>,
    links: Vec<LinkHit>,
    controls: Vec<ControlHit>,
    scroll_boxes: Vec<ScrollBox>,
    form_state: &'a FormState,
    scroll_state: &'a ScrollState,
    /// Element pointer -> document-order index (stable control keys).
    element_index: HashMap<usize, usize>,
    /// Element pointer -> child-index path from the root
    /// (the JS interpreter's element addressing).
    element_paths: HashMap<usize, Vec<usize>>,
    /// Document-order index -> element (deferred abspos lookup).
    elements: Vec<&'a Element>,
    /// Enclosing forms, innermost last.
    form_stack: Vec<FormInfo>,
    /// Element ptr -> form owner (ancestor or `form=`).
    form_owners: HashMap<usize, FormInfo>,
    /// Form element ptr -> its FormInfo.
    form_infos: HashMap<usize, FormInfo>,
    /// Element ptrs disabled via fieldset[disabled] (first
    /// legend excepted) or their own disabled attribute.
    disabled_controls: std::collections::HashSet<usize>,
    floats: Vec<FloatBox>,
    cb_stack: Vec<CbFrame>,
    /// Stacking-key stack: each block pushes parent + delta
    /// (float +1, positioned auto +3, z-index scaled), paint
    /// emits key + kind offset (fill 0, image/control 1,
    /// text 2) and layout stable-sorts by it at the end. This
    /// approximates CSS painting order without a display-list
    /// tree; nested stacking contexts compare additively.
    z_stack: Vec<i32>,
    viewport_w: f32,
    viewport_h: f32,
    /// Fragment anchors (unzoomed y), first occurrence wins.
    anchors: Vec<(String, f32)>,
    /// Element border-box tops by DOM path (unzoomed y).
    element_offsets: Vec<(Vec<usize>, f32)>,
    element_offsets_seen: std::collections::HashSet<Vec<usize>>,
    /// Used-overflow overrides by element pointer: the
    /// element whose overflow propagated to the viewport
    /// computes to `visible` itself, whatever the cascade
    /// said, so it neither clips nor records a scroll box.
    overflow_override: HashMap<usize, (Overflow, Overflow)>,
    /// Animation clock state for this frame (Leap-21):
    /// retained runtime + frame time in monotonic ms. When
    /// present, `style_for` layers sampled animation /
    /// transition values over the base computed style.
    anim: Option<(&'a crate::anim_clock::AnimationRuntime, f64)>,
    /// Border-box size of the block most recently finished by
    /// `layout_block_inner` (set after its children, so the
    /// caller that just laid a box out reads its own size).
    /// Inline-block collection uses it for the atomic width.
    last_block_box: (f32, f32),
}

/// Lay the document out at `viewport_width` CSS px. Coordinates in
/// the returned display list are already zoom-scaled.
pub fn layout_document(doc: &Document, viewport_width: f32, zoom: f32, measure: Measure) -> Layout {
    layout_document_with_state(doc, viewport_width, zoom, measure, &FormState::default())
}

/// Like [`layout_document`], with caller-held form widget state.
pub fn layout_document_with_state(
    doc: &Document,
    viewport_width: f32,
    zoom: f32,
    measure: Measure,
    form_state: &FormState,
) -> Layout {
    // No viewport height known: fixed/bottom offsets resolve
    // against a nominal 800px viewport. The shell passes the
    // real canvas height via layout_document_viewport.
    layout_document_viewport(doc, viewport_width, 800.0 * zoom, zoom, measure, form_state)
}

/// Full layout entry: viewport width+height in device px
/// (pre-zoom division happens inside, matching how the shell
/// passes canvas size). Viewport height is the containing
/// block height for `position: fixed` and root abspos boxes.
/// Fixed boxes are placed against the viewport at scroll 0;
/// they scroll with the document in this slice (the display
/// list has no scroll offset -- labeled limit).
pub fn layout_document_viewport(
    doc: &Document,
    viewport_width: f32,
    viewport_height: f32,
    zoom: f32,
    measure: Measure,
    form_state: &FormState,
) -> Layout {
    layout_document_viewport_with_scroll(
        doc,
        viewport_width,
        viewport_height,
        zoom,
        measure,
        form_state,
        &ScrollState::default(),
    )
}

/// Like [`layout_document_viewport`], with caller-held scroll
/// offsets for `overflow:auto/scroll` boxes. Content of those
/// boxes is translated by the clamped offset and clipped to
/// the padding box; the resulting [`Layout::scroll_boxes`]
/// carry the geometry the shell paints/hit-tests bars from.
pub fn layout_document_viewport_with_scroll(
    doc: &Document,
    viewport_width: f32,
    viewport_height: f32,
    zoom: f32,
    measure: Measure,
    form_state: &FormState,
    scroll_state: &ScrollState,
) -> Layout {
    layout_document_inner(
        doc,
        viewport_width,
        viewport_height,
        zoom,
        measure,
        form_state,
        scroll_state,
        None,
    )
}

/// Like [`layout_document_viewport_with_scroll`], with the
/// Leap-21 animation clock layered in: sampled CSS
/// animation/transition values at `now_ms` (monotonic
/// milliseconds on the runtime's page epoch) override the
/// base computed style during layout and paint. The caller
/// ticks the runtime at the same `now_ms` first (registering
/// animations, triggering transitions, collecting events);
/// layout itself stays a pure function of document + runtime
/// state + frame time.
#[allow(clippy::too_many_arguments)]
pub fn layout_document_animated(
    doc: &Document,
    viewport_width: f32,
    viewport_height: f32,
    zoom: f32,
    measure: Measure,
    form_state: &FormState,
    scroll_state: &ScrollState,
    runtime: &crate::anim_clock::AnimationRuntime,
    now_ms: f64,
) -> Layout {
    layout_document_inner(
        doc,
        viewport_width,
        viewport_height,
        zoom,
        measure,
        form_state,
        scroll_state,
        Some((runtime, now_ms)),
    )
}

#[allow(clippy::too_many_arguments)]
fn layout_document_inner(
    doc: &Document,
    viewport_width: f32,
    viewport_height: f32,
    zoom: f32,
    measure: Measure,
    form_state: &FormState,
    scroll_state: &ScrollState,
    anim: Option<(&crate::anim_clock::AnimationRuntime, f64)>,
) -> Layout {
    let zoom = zoom.clamp(0.25, 5.0);
    fn index_elements<'a>(
        el: &'a Element,
        path: &mut Vec<usize>,
        map: &mut HashMap<usize, usize>,
        paths: &mut HashMap<usize, Vec<usize>>,
        elements: &mut Vec<&'a Element>,
    ) {
        map.insert(el as *const Element as usize, elements.len());
        paths.insert(el as *const Element as usize, path.clone());
        elements.push(el);
        for (i, child) in el.children.iter().enumerate() {
            if let Node::Element(e) = child {
                path.push(i);
                index_elements(e, path, map, paths, elements);
                path.pop();
            }
        }
    }
    let mut element_index = HashMap::new();
    let mut element_paths = HashMap::new();
    let mut elements = Vec::new();
    index_elements(
        &doc.root,
        &mut Vec::new(),
        &mut element_index,
        &mut element_paths,
        &mut elements,
    );
    // Form owners + fieldset-disabled state, computed over the
    // whole document so `form=` controls outside their form and
    // fieldset[disabled] descendants behave as in browsers.
    let (form_owners, form_infos, disabled_controls) = {
        fn walk_forms<'a>(el: &'a Element, out: &mut Vec<&'a Element>) {
            for child in &el.children {
                if let Node::Element(child) = child {
                    if child.tag == "form" {
                        out.push(child);
                        continue;
                    }
                    walk_forms(child, out);
                }
            }
        }
        let mut form_els: Vec<&Element> = Vec::new();
        if doc.root.tag == "form" {
            form_els.push(&doc.root);
        } else {
            walk_forms(&doc.root, &mut form_els);
        }
        let infos: Vec<FormInfo> = form_els
            .iter()
            .enumerate()
            .map(|(index, el)| FormInfo {
                index,
                id: el.attr("id").unwrap_or("").to_string(),
                action: el
                    .attr("action")
                    .and_then(|a| resolve_url(&doc.base_url, a)),
                method: el.attr("method").unwrap_or("get").to_ascii_lowercase(),
                enctype: el
                    .attr("enctype")
                    .unwrap_or("application/x-www-form-urlencoded")
                    .to_ascii_lowercase(),
                novalidate: el.attr("novalidate").is_some(),
            })
            .collect();
        let mut by_id: HashMap<String, usize> = HashMap::new();
        for (i, el) in form_els.iter().enumerate() {
            if let Some(id) = el.attr("id") {
                by_id.entry(id.to_string()).or_insert(i);
            }
        }
        let form_ptrs: Vec<usize> = form_els
            .iter()
            .map(|el| *el as *const Element as usize)
            .collect();
        let mut owners: HashMap<usize, FormInfo> = HashMap::new();
        let mut disabled: std::collections::HashSet<usize> = std::collections::HashSet::new();
        fn walk(
            el: &Element,
            infos: &[FormInfo],
            by_id: &HashMap<String, usize>,
            form_ptrs: &[usize],
            ancestor: Option<usize>,
            fieldset_disabled: bool,
            owners: &mut HashMap<usize, FormInfo>,
            disabled: &mut std::collections::HashSet<usize>,
        ) {
            for child in &el.children {
                let Node::Element(child) = child else {
                    continue;
                };
                let ptr = child as *const Element as usize;
                if matches!(
                    child.tag.as_str(),
                    "input" | "button" | "select" | "textarea" | "fieldset" | "output"
                ) {
                    let owner = match child.attr("form") {
                        Some(id) => by_id.get(id).copied(),
                        None => ancestor,
                    };
                    if let Some(i) = owner {
                        owners.insert(ptr, infos[i].clone());
                    }
                    if fieldset_disabled || child.attr("disabled").is_some() {
                        disabled.insert(ptr);
                    }
                }
                match child.tag.as_str() {
                    "form" => {
                        let idx = form_ptrs.iter().position(|p| *p == ptr);
                        walk(
                            child,
                            infos,
                            by_id,
                            form_ptrs,
                            idx.or(ancestor),
                            fieldset_disabled,
                            owners,
                            disabled,
                        );
                    }
                    "fieldset" if child.attr("disabled").is_some() => {
                        let mut legend_seen = false;
                        for grand in &child.children {
                            if let Node::Element(grand) = grand {
                                if grand.tag == "legend" && !legend_seen {
                                    legend_seen = true;
                                    // Wrap: walk legend's children
                                    // with the outer disabled state.
                                    let holder = grand;
                                    walk(
                                        holder,
                                        infos,
                                        by_id,
                                        form_ptrs,
                                        ancestor,
                                        fieldset_disabled,
                                        owners,
                                        disabled,
                                    );
                                } else {
                                    // Treat grand as a container:
                                    // recurse via a synthetic step
                                    // by walking its parent shape.
                                    walk_one(
                                        grand, infos, by_id, form_ptrs, ancestor, true, owners,
                                        disabled,
                                    );
                                }
                            }
                        }
                    }
                    _ => walk(
                        child,
                        infos,
                        by_id,
                        form_ptrs,
                        ancestor,
                        fieldset_disabled,
                        owners,
                        disabled,
                    ),
                }
            }
        }
        fn walk_one(
            el: &Element,
            infos: &[FormInfo],
            by_id: &HashMap<String, usize>,
            form_ptrs: &[usize],
            ancestor: Option<usize>,
            fieldset_disabled: bool,
            owners: &mut HashMap<usize, FormInfo>,
            disabled: &mut std::collections::HashSet<usize>,
        ) {
            // Record el itself, then its children.
            let ptr = el as *const Element as usize;
            if matches!(
                el.tag.as_str(),
                "input" | "button" | "select" | "textarea" | "fieldset" | "output"
            ) {
                let owner = match el.attr("form") {
                    Some(id) => by_id.get(id).copied(),
                    None => ancestor,
                };
                if let Some(i) = owner {
                    owners.insert(ptr, infos[i].clone());
                }
                if fieldset_disabled || el.attr("disabled").is_some() {
                    disabled.insert(ptr);
                }
            }
            walk(
                el,
                infos,
                by_id,
                form_ptrs,
                ancestor,
                fieldset_disabled,
                owners,
                disabled,
            );
        }
        walk(
            &doc.root,
            &infos,
            &by_id,
            &form_ptrs,
            None,
            false,
            &mut owners,
            &mut disabled,
        );
        let form_infos: HashMap<usize, FormInfo> = form_ptrs
            .iter()
            .copied()
            .zip(infos.iter().cloned())
            .collect();
        (owners, form_infos, disabled)
    };
    let width = (viewport_width / zoom).max(80.0);
    let height_vp = (viewport_height / zoom).max(80.0);
    let mut ctx = Ctx {
        doc,
        measure,
        zoom,
        items: Vec::new(),
        links: Vec::new(),
        controls: Vec::new(),
        scroll_boxes: Vec::new(),
        form_state,
        scroll_state,
        element_index,
        element_paths,
        elements,
        form_stack: Vec::new(),
        form_owners,
        form_infos,
        disabled_controls,
        floats: Vec::new(),
        // Initial containing block: viewport-sized, origin 0,0.
        cb_stack: vec![CbFrame {
            x: 0.0,
            y: 0.0,
            w: width,
            deferred: Vec::new(),
            fixed_cb: true,
            is_viewport: true,
        }],
        z_stack: vec![0],
        viewport_w: width,
        viewport_h: height_vp,
        anchors: Vec::new(),
        element_offsets: Vec::new(),
        element_offsets_seen: std::collections::HashSet::new(),
        overflow_override: HashMap::new(),
        anim,
        last_block_box: (0.0, 0.0),
    };
    let body = doc.body();
    let root_style = ComputedStyle::default();
    // Include <html> in the ancestor path so `html ...` selectors
    // and `:root` match, and body inherits from the root style.
    let html = doc.root.find_first("html");
    let (path, parent_style): (Vec<&Element>, ComputedStyle) = match html {
        Some(html) if !std::ptr::eq(html, body) => {
            let html_style = ctx.style_for(&[html], &root_style);
            (vec![html, body], html_style)
        }
        _ => (vec![body], root_style.clone()),
    };
    let body_style = ctx.style_for(&path, &parent_style);
    // Root overflow propagation (CSS Overflow 3 section
    // 3.3): html's values go to the viewport, unless html is
    // visible in both axes and a body child exists, in which
    // case body's do. The element propagated from then uses
    // `visible` itself (override below), so e.g.
    // `body { overflow: hidden }` locks page scroll instead
    // of clipping the body box to its own content height,
    // and `html { overflow: hidden } body { overflow: auto }`
    // leaves body scrolling as an ordinary box inside a
    // locked viewport. A display:none root propagates
    // nothing; a display:none body never propagates. Any
    // active `contain` on html or body disables the body
    // deferral (CSS Containment): the viewport then takes
    // html's values (visible reads as auto) and body keeps
    // its own overflow as an ordinary box; html's own
    // propagation is unaffected.
    let root_overflow = {
        let html_el = html.filter(|html| !std::ptr::eq(*html, body));
        let root_values = match html_el {
            Some(_) if parent_style.display == Display::None => None,
            Some(_) => Some((parent_style.overflow_x, parent_style.overflow_y)),
            // No html element: the body (or fragment root) is
            // the document element and propagates as root.
            None => Some((body_style.overflow_x, body_style.overflow_y)),
        };
        let body_values = if html_el.is_some() && body_style.display != Display::None {
            Some((body_style.overflow_x, body_style.overflow_y))
        } else {
            None
        };
        let body_propagation_disabled = html_el.is_some()
            && (parent_style.active_contain().any() || body_style.active_contain().any());
        if html_el.is_some() && parent_style.display == Display::None {
            propagate_root_overflow(None, None, false)
        } else if html_el.is_none() {
            propagate_root_overflow(root_values, None, false)
        } else {
            propagate_root_overflow(root_values, body_values, body_propagation_disabled)
        }
    };
    // Canvas background (CSS Backgrounds 3 section 2.11.2):
    // html's background paints the canvas; body's propagates
    // only when html has none -- and not at all when
    // containment disabled body propagation, in which case
    // the body background paints just the body box (its fill
    // is emitted by layout as usual).
    let background = if root_overflow.body_propagation_disabled {
        parent_style.background
    } else {
        parent_style.background.or(body_style.background)
    };
    match root_overflow.source {
        ViewportOverflowSource::Body => {
            ctx.overflow_override
                .insert(body as *const Element as usize, root_overflow.body_used);
        }
        ViewportOverflowSource::Root => {
            let target = html
                .filter(|html| !std::ptr::eq(*html, body))
                .unwrap_or(body);
            ctx.overflow_override
                .insert(target as *const Element as usize, root_overflow.root_used);
        }
        ViewportOverflowSource::None => {}
    }
    let height = ctx.layout_block(body, &path, &parent_style, 0.0, 0.0, width, None);
    // Root abspos/fixed boxes deferred to the initial
    // containing block, whose height is the viewport height.
    let root_frame = ctx.cb_stack.pop().expect("root cb frame");
    ctx.process_deferred(root_frame, height_vp);
    // Abspos overflow extends the scrollable height.
    let paint_bottom = ctx
        .items
        .iter()
        .map(|item| {
            let bottom = match item {
                Paint::Fill { y, h, .. }
                | Paint::Border { y, h, .. }
                | Paint::Image { y, h, .. }
                | Paint::Control { y, h, .. } => y + h,
                Paint::Text { y, size, .. } => y + size * 0.35,
            };
            // Overflow-clipped paint is not scrollable overflow.
            let bottom = match item.clip() {
                Some(clip) => bottom.min(clip.bottom()),
                None => bottom,
            };
            bottom / zoom
        })
        .fold(0.0f32, f32::max);
    let height = height.max(paint_bottom);
    // Scrollable width, same rule as the height: rightmost
    // painted edge, ancestor-clipped paint counting only
    // where it paints. At least the viewport width, so a
    // fitting page reports no horizontal overflow.
    let paint_right = ctx
        .items
        .iter()
        .map(|item| {
            let bounds = paint_bounds(item);
            let right = match item.clip() {
                Some(clip) => bounds.right().min(clip.right()),
                None => bounds.right(),
            };
            right / zoom
        })
        .fold(0.0f32, f32::max);
    let content_width = width.max(paint_right);
    // A `hidden` viewport axis (including propagated `clip`,
    // interpreted as `hidden`) clips paint to the viewport
    // in the display list itself: the shell cannot scroll
    // that axis, so nothing may paint or hit-test past the
    // viewport edge. User-scrollable axes keep their full
    // extent for the shell's page scroll. Extents above were
    // measured first, so `Layout::width/height` still report
    // the full scrollable size.
    // Border-radius on the element whose overflow propagated
    // to the viewport rounds the viewport clip itself (the
    // root path of overflow clipping): the shape is the
    // viewport rect with that element's radii resolved
    // against it, cutting only the hidden axes.
    let viewport_radii = if root_overflow.viewport_x == Overflow::Hidden
        || root_overflow.viewport_y == Overflow::Hidden
    {
        let source_style = match root_overflow.source {
            ViewportOverflowSource::Body => &body_style,
            _ => &parent_style,
        };
        source_style
            .border_radius
            .resolve(width, height_vp)
            .scaled(zoom)
    } else {
        CornerRadii::ZERO
    };
    if root_overflow.viewport_x == Overflow::Hidden || root_overflow.viewport_y == Overflow::Hidden
    {
        const SPAN: f32 = 1_000_000.0;
        let rect = ClipRect::new(
            if root_overflow.viewport_x == Overflow::Hidden {
                0.0
            } else {
                -SPAN
            },
            if root_overflow.viewport_y == Overflow::Hidden {
                0.0
            } else {
                -SPAN
            },
            if root_overflow.viewport_x == Overflow::Hidden {
                width * zoom
            } else {
                SPAN * 2.0
            },
            if root_overflow.viewport_y == Overflow::Hidden {
                height_vp * zoom
            } else {
                SPAN * 2.0
            },
        )
        .with_shape(RoundedClip {
            x: 0.0,
            y: 0.0,
            w: width * zoom,
            h: height_vp * zoom,
            radii: viewport_radii,
            clip_x: root_overflow.viewport_x == Overflow::Hidden,
            clip_y: root_overflow.viewport_y == Overflow::Hidden,
        });
        for item in &mut ctx.items {
            let clip = item.clip_mut();
            *clip = Some(match *clip {
                Some(existing) => existing.intersect(rect),
                None => rect,
            });
        }
        for link in &mut ctx.links {
            let hit = ClipRect::new(link.x, link.y, link.w, link.h).intersect(rect);
            link.x = hit.x;
            link.y = hit.y;
            link.w = hit.w;
            link.h = hit.h;
        }
        for control in &mut ctx.controls {
            let hit = ClipRect::new(control.x, control.y, control.w, control.h).intersect(rect);
            control.x = hit.x;
            control.y = hit.y;
            control.w = hit.w;
            control.h = hit.h;
        }
        for b in &mut ctx.scroll_boxes {
            b.clip = Some(match b.clip {
                Some(existing) => existing.intersect(rect),
                None => rect,
            });
        }
    }
    // Painting order: stable sort by stacking key. Links and
    // controls sort the same way so hit tests (reverse scan)
    // find the topmost box first.
    ctx.items.sort_by_key(|item| item.z());
    ctx.links.sort_by_key(|link| link.z);
    ctx.controls.sort_by_key(|control| control.z);
    ctx.scroll_boxes.sort_by_key(|b| b.z);
    Layout {
        items: ctx.items,
        links: ctx.links,
        controls: ctx.controls,
        scroll_boxes: ctx.scroll_boxes,
        height: height * zoom,
        width: content_width * zoom,
        viewport_overflow_x: root_overflow.viewport_x,
        viewport_overflow_y: root_overflow.viewport_y,
        viewport_overflow_source: root_overflow.source,
        background,
        viewport_radii,
        anchors: ctx
            .anchors
            .into_iter()
            .map(|(name, y)| (name, y * zoom))
            .collect(),
        element_offsets: ctx
            .element_offsets
            .into_iter()
            .map(|(path, y)| (path, y * zoom))
            .collect(),
    }
}

impl Ctx<'_> {
    /// Base computed style for `path`, with Leap-21 sampled
    /// animation/transition values layered over it when this
    /// frame carries a clock. Element identity for the clock
    /// is the child-index path (the JS/layout addressing).
    fn style_for(&self, path: &[&Element], parent: &ComputedStyle) -> ComputedStyle {
        let mut style = computed_style(self.doc, path, parent);
        if let Some((runtime, now_ms)) = self.anim {
            if let Some(el) = path.last() {
                if let Some(index_path) = self.element_paths.get(&(*el as *const Element as usize))
                {
                    let overrides = runtime.overrides(self.doc, index_path, &style, parent, now_ms);
                    if !overrides.is_empty() {
                        apply_animated_values(&mut style, parent, &overrides);
                    }
                }
            }
        }
        style
    }

    /// Record a fragment target (`id`, or `<a name>`) at an
    /// unzoomed y. First in document order wins, as in browsers.
    fn record_anchor(&mut self, el: &Element, y: f32) {
        // Every laid-out box also records its top by DOM path
        // for scrollIntoView (first layout wins; relayouts of
        // the same element keep the first, in-flow position).
        if let Some(path) = self
            .element_paths
            .get(&(el as *const Element as usize))
            .cloned()
        {
            if self.element_offsets_seen.insert(path.clone()) {
                self.element_offsets.push((path, y.max(0.0)));
            }
        }
        let name = el.attr("id").filter(|id| !id.is_empty()).or_else(|| {
            if el.tag == "a" {
                el.attr("name").filter(|n| !n.is_empty())
            } else {
                None
            }
        });
        if let Some(name) = name {
            if !self.anchors.iter().any(|(existing, _)| existing == name) {
                self.anchors.push((name.to_string(), y.max(0.0)));
            }
        }
    }

    /// Current stacking key plus a paint-kind offset
    /// (fill 0, image/control 1, text 2).
    fn z_key(&self, kind_offset: i32) -> i32 {
        self.z_stack.last().copied().unwrap_or(0) + kind_offset
    }

    /// Stacking delta a block contributes for itself and its
    /// subtree. Floats layer above block backgrounds but below
    /// inline text; positioned boxes above both, ordered by
    /// z-index (auto/0 in the positioned layer, negative
    /// behind in-flow content).
    fn stacking_delta(style: &ComputedStyle) -> i32 {
        if style.contain.layout_or_paint() && style.z_index.is_none() {
            // Layout/paint containment creates a stacking
            // context at stack level 0: it layers with
            // positioned z-auto boxes even when static or
            // floated, and its descendants' z-indexes compete
            // only inside it (the additive key approximates
            // that scoping, as for positioned boxes).
            3
        } else if style.position != Position::Static {
            match style.z_index {
                None | Some(0) => 3,
                Some(z) if z > 0 => 3 + z.min(900),
                Some(z) => z - 1,
            }
        } else if style.float != FloatSide::None {
            1
        } else {
            0
        }
    }

    /// Unzoomed width of text in a computed style. When a
    /// loaded webfont serves the run, covered codepoints
    /// measure with that face and uncovered ones fall back
    /// per-codepoint -- the same split paint rasterizes.
    fn measure_str(&self, text: &str, style: &ComputedStyle) -> f32 {
        let size = style.font_size * self.zoom;
        let first = text.chars().find(|c| !c.is_whitespace()).unwrap_or('x');
        let face = self
            .doc
            .loaded_face_for(&style.font_family, style.bold, style.italic, first);
        let width = match face {
            Some(index) => {
                let font = &self.doc.webfonts[index].font;
                let mut total = 0.0f32;
                let mut buf = [0u8; 4];
                for ch in text.chars() {
                    let one = ch.encode_utf8(&mut buf);
                    total += if font.has_glyph(ch) {
                        (self.measure)(one, size, false, Some(font))
                    } else {
                        (self.measure)(one, size, style.bold, None)
                    };
                }
                total
            }
            None => (self.measure)(text, size, style.bold, None),
        };
        width / self.zoom
    }

    /// Unzoomed width in the UI font (form-control labels,
    /// which the shell always draws with the UI font).
    fn measure_plain(&self, text: &str, size: f32, bold: bool) -> f32 {
        (self.measure)(text, size * self.zoom, bold, None) / self.zoom
    }

    /// Queue an abspos/fixed element on its containing block:
    /// nearest positioned (or layout/paint containment)
    /// ancestor's frame for abspos; for fixed, the nearest
    /// containment frame, else the root frame (viewport).
    fn defer(
        &mut self,
        el: &Element,
        path: &[&Element],
        parent: &ComputedStyle,
        style: &ComputedStyle,
        static_x: f32,
        static_y: f32,
        static_w: f32,
    ) {
        let index_of = |e: &Element| {
            self.element_index
                .get(&(e as *const Element as usize))
                .copied()
                .unwrap_or(0)
        };
        let deferred = Deferred {
            index: index_of(el),
            path: path.iter().map(|e| index_of(e)).collect(),
            parent: parent.clone(),
            static_x,
            static_y,
            static_w,
        };
        if style.position == Position::Fixed {
            // Nearest fixed containing block: a layout/paint
            // containment ancestor captures fixed descendants;
            // positioned ancestors alone do not.
            let frame = self
                .cb_stack
                .iter_mut()
                .rev()
                .find(|f| f.fixed_cb)
                .expect("root frame is a fixed containing block");
            frame.deferred.push(deferred);
        } else if let Some(frame) = self.cb_stack.last_mut() {
            frame.deferred.push(deferred);
        }
    }

    /// Lay out abspos boxes deferred to a containing block
    /// whose padding-box height is now known. Width: explicit,
    /// left+right stretch, else shrink-to-fit capped at the
    /// containing block. Bottom-anchored boxes lay out at
    /// their static y then shift into place.
    fn process_deferred(&mut self, frame: CbFrame, cb_h: f32) {
        for deferred in frame.deferred {
            let Some(el) = self.elements.get(deferred.index).copied() else {
                continue;
            };
            let path: Vec<&Element> = deferred
                .path
                .iter()
                .filter_map(|i| self.elements.get(*i).copied())
                .collect();
            if path.is_empty() {
                continue;
            }
            let style = self.style_for(&path, &deferred.parent);
            if style.display == Display::None {
                continue;
            }
            // Fixed boxes resolve against the viewport only
            // when no containment ancestor captured them (the
            // root frame); a containment frame's padding box
            // is their containing block, exactly like abspos.
            let viewport_fixed = style.position == Position::Fixed && frame.is_viewport;
            let (cb_x, cb_y, cb_w) = if viewport_fixed {
                (0.0, 0.0, self.viewport_w)
            } else {
                (frame.x, frame.y, frame.w)
            };
            let cb_h = if viewport_fixed {
                self.viewport_h
            } else {
                cb_h
            };
            let left = style.offsets[3].map(|o| o.resolve(cb_w));
            let right = style.offsets[1].map(|o| o.resolve(cb_w));
            let top = style.offsets[0].map(|o| o.resolve(cb_h));
            let bottom = style.offsets[2].map(|o| o.resolve(cb_h));
            let margins_lr = style.margin[1] + style.margin[3];
            let padding_lr = style.padding[1] + style.padding[3] + style.border_width * 2.0;
            // Desired content-box width; avail_w stays the
            // containing-block width so percentage widths and
            // offsets inside resolve against it.
            let content_w = if let Some(w) = style.used_width(cb_w) {
                w
            } else if let (Some(l), Some(r)) = (left, right) {
                (cb_w - l - r - margins_lr - padding_lr).max(20.0)
            } else {
                (self.intrinsic_width(el, &path, &deferred.parent, cb_w) - padding_lr).max(20.0)
            }
            .clamp(20.0, (cb_w - margins_lr - padding_lr).max(20.0));
            let margin_box_w = content_w + padding_lr + margins_lr;
            let x = if let Some(l) = left {
                cb_x + l
            } else if let Some(r) = right {
                cb_x + cb_w - r - margin_box_w
            } else {
                deferred.static_x
            };
            let y = if let Some(t) = top {
                cb_y + t
            } else {
                deferred.static_y
            };
            let forced_h = match (top, bottom, style.height) {
                (Some(t), Some(b), None) => Some(
                    (cb_h
                        - t
                        - b
                        - style.margin[0]
                        - style.margin[2]
                        - style.padding[0]
                        - style.padding[2]
                        - style.border_width * 2.0)
                        .max(0.0),
                ),
                _ => None,
            };
            let marks = self.marks();
            let h = self.layout_block_forced(
                el,
                &path,
                &deferred.parent,
                x,
                y,
                cb_w,
                None,
                forced_h,
                Some(content_w),
            );
            if top.is_none() {
                if let Some(b) = bottom {
                    let target_y = cb_y + cb_h - b - h;
                    let end = self.marks();
                    self.shift_slices(marks, end, 0.0, target_y - y);
                }
            }
            let _ = deferred.static_w;
        }
    }

    /// Left/right intrusion of placed floats into the band
    /// [y, y+h) of a container spanning [x, x+w). Geometric:
    /// a float only intrudes where it actually overlaps.
    fn float_intrusions(&self, x: f32, y: f32, w: f32, h: f32) -> (f32, f32) {
        let (mut left, mut right) = (0.0f32, 0.0f32);
        for float in &self.floats {
            if float.y >= y + h || float.y + float.h <= y {
                continue;
            }
            match float.side {
                FloatSide::Left if float.x < x + w => {
                    left = left.max((float.x + float.w - x).clamp(0.0, w));
                }
                FloatSide::Right if float.x + float.w > x => {
                    right = right.max((x + w - float.x).clamp(0.0, w));
                }
                _ => {}
            }
        }
        (left, right)
    }

    /// Smallest float bottom strictly below y among floats
    /// overlapping the container's x-range (line-box push-down
    /// and float stacking).
    fn next_float_bottom(&self, x: f32, y: f32, w: f32) -> Option<f32> {
        self.floats
            .iter()
            .filter(|f| f.x < x + w && f.x + f.w > x && f.y + f.h > y + 0.5)
            .map(|f| f.y + f.h)
            .fold(None, |acc: Option<f32>, bottom| {
                Some(acc.map_or(bottom, |a| a.min(bottom)))
            })
    }

    /// Y a cleared box must drop to: bottom of floats on the
    /// cleared side(s) overlapping the container x-range.
    fn clear_bottom(&self, clear: Clear, x: f32, w: f32) -> f32 {
        self.floats
            .iter()
            .filter(|f| f.x < x + w && f.x + f.w > x)
            .filter(|f| match clear {
                Clear::Left => f.side == FloatSide::Left,
                Clear::Right => f.side == FloatSide::Right,
                Clear::Both => true,
                Clear::None => false,
            })
            .map(|f| f.y + f.h)
            .fold(0.0f32, f32::max)
    }

    /// Relative-position shift: left/top win over right/bottom.
    /// Percentage top/bottom resolve against container width in
    /// this slice (containing-block height is not known when
    /// the shift is applied in block flow; labeled limit).
    fn relative_offset(style: &ComputedStyle, container_w: f32) -> (f32, f32) {
        let dx = if let Some(left) = style.offsets[3] {
            left.resolve(container_w)
        } else if let Some(right) = style.offsets[1] {
            -right.resolve(container_w)
        } else {
            0.0
        };
        let dy = if let Some(top) = style.offsets[0] {
            top.resolve(container_w)
        } else if let Some(bottom) = style.offsets[2] {
            -bottom.resolve(container_w)
        } else {
            0.0
        };
        (dx, dy)
    }

    /// Apply a relative-position shift to the slice emitted
    /// since marks (flex/grid items, floats).
    fn shift_relative(
        &mut self,
        marks: (usize, usize, usize, usize),
        style: &ComputedStyle,
        container_w: f32,
    ) {
        if style.position == Position::Relative {
            let (dx, dy) = Self::relative_offset(style, container_w);
            let end = self.marks();
            self.shift_slices(marks, end, dx, dy);
        }
    }

    /// Lay out a block element. Returns its margin-box height.
    /// `marker` is a list bullet/number drawn in the left padding.
    fn layout_block(
        &mut self,
        el: &Element,
        path: &[&Element],
        parent: &ComputedStyle,
        x: f32,
        y: f32,
        avail_w: f32,
        marker: Option<&str>,
    ) -> f32 {
        self.layout_block_forced(el, path, parent, x, y, avail_w, marker, None, None)
    }

    /// `forced_h`/`forced_w`: content-box size imposed by
    /// flex/grid stretch, float shrink-to-fit, or abspos
    /// sizing (overrides natural content size).
    #[allow(clippy::too_many_arguments)]
    fn layout_block_forced(
        &mut self,
        el: &Element,
        path: &[&Element],
        parent: &ComputedStyle,
        x: f32,
        y: f32,
        avail_w: f32,
        marker: Option<&str>,
        forced_h: Option<f32>,
        forced_w: Option<f32>,
    ) -> f32 {
        let mut style = self.style_for(path, parent);
        if let Some((ox, oy)) = self
            .overflow_override
            .get(&(el as *const Element as usize))
            .copied()
        {
            // Propagated to the viewport: used value here is
            // `visible`, so no clip, no scroll box, no BFC
            // from overflow.
            style.overflow_x = ox;
            style.overflow_y = oy;
            style.overflow_bfc = ox.is_scrollable() || oy.is_scrollable();
        }
        if style.display == Display::None {
            return 0.0;
        }
        let parent_z = self.z_stack.last().copied().unwrap_or(0);
        self.z_stack.push(parent_z + Self::stacking_delta(&style));
        let h = self.layout_block_inner(
            el, path, parent, &style, x, y, avail_w, marker, forced_h, forced_w,
        );
        self.z_stack.pop();
        h
    }

    #[allow(clippy::too_many_arguments)]
    fn layout_block_inner(
        &mut self,
        el: &Element,
        path: &[&Element],
        parent: &ComputedStyle,
        style: &ComputedStyle,
        x: f32,
        y: f32,
        avail_w: f32,
        marker: Option<&str>,
        forced_h: Option<f32>,
        forced_w: Option<f32>,
    ) -> f32 {
        let style = style.clone();
        let _ = parent;
        if el.tag == "hr" {
            self.record_anchor(el, y + style.margin[0]);
            let line_y = y + style.margin[0] + 1.0;
            self.fill(x, line_y, avail_w, 1.5, CssColor::rgb(0xbb, 0xbb, 0xbb));
            return style.margin[0] + style.margin[2] + 3.0;
        }
        let mut content_w = avail_w
            - style.margin[1]
            - style.margin[3]
            - style.padding[1]
            - style.padding[3]
            - style.border_width * 2.0;
        // An explicit width wider than the containing block
        // overflows it (CSS 2.1 section 10.3.3: the used
        // margin-right absorbs the difference in LTR); it is
        // not clamped to fit. That overflow is what ancestor
        // overflow clips cut and what scrollable-overflow /
        // root horizontal scroll ranges measure. Flex/grid/
        // float/abspos sizing still imposes `forced_w` below.
        if let Some(w) = style.used_width(avail_w) {
            content_w = w;
        }
        if let Some(max) = style.max_width {
            content_w = content_w.min(max);
        }
        if let Some(min_w) = style.min_width {
            content_w = content_w.max(min_w);
        }
        if let Some(forced) = forced_w {
            content_w = forced;
            if let Some(max) = style.max_width {
                content_w = content_w.min(max);
            }
            if let Some(min_w) = style.min_width {
                content_w = content_w.max(min_w);
            }
        }
        content_w = content_w.max(20.0);
        let box_w = content_w + style.padding[1] + style.padding[3] + style.border_width * 2.0;
        let box_x = if style.margin_auto_lr
            && box_w < avail_w
            && forced_w.is_none()
            && style.float == FloatSide::None
        {
            x + (avail_w - box_w) / 2.0
        } else {
            x + style.margin[3]
        };
        let box_y = y + style.margin[0];
        self.record_anchor(el, box_y);
        let content_x = box_x + style.border_width + style.padding[3];
        let content_y = box_y + style.border_width + style.padding[0];

        let insert_at = self.items.len();
        if let Some(marker) = marker {
            let size = style.font_size;
            self.text(
                content_x - 22.0,
                content_y + size,
                marker.to_string(),
                &style,
                None,
            );
        }
        // Descendant paint starts here; if this box clips
        // (overflow != visible) everything emitted from here
        // to the end of layout -- in-flow, floated, and abspos
        // descendants whose containing block is this box or
        // below it -- is clipped to the padding box below.
        // Abspos boxes deferred to an ancestor containing
        // block and fixed boxes are emitted outside this
        // slice, so they escape the clip, as in CSS.
        let clip_start = self.marks();
        let anchors_start = self.anchors.len();
        let offsets_start = self.element_offsets.len();
        // Positioned boxes are containing blocks for abspos
        // descendants (padding box); layout/paint containment
        // boxes are containing blocks for abspos *and* fixed
        // descendants. The frame collects them until this
        // box's height is final, so contained abspos/fixed
        // paint lands inside this box's clip slice below.
        let pushed_cb = style.position != Position::Static || style.contain.layout_or_paint();
        if pushed_cb {
            self.cb_stack.push(CbFrame {
                x: box_x + style.border_width,
                y: box_y + style.border_width,
                w: (box_w - style.border_width * 2.0).max(0.0),
                deferred: Vec::new(),
                fixed_cb: style.contain.layout_or_paint(),
                is_viewport: false,
            });
        }
        let floats_before = self.floats.len();
        if el.tag == "form" {
            let ptr = el as *const Element as usize;
            if let Some(info) = self.form_infos.get(&ptr).cloned() {
                self.form_stack.push(info);
            }
        }
        let content_h = if el.tag == "img" || el.tag == "picture" {
            let img_el = if el.tag == "picture" {
                el.children.iter().find_map(|c| match c {
                    Node::Element(e) if e.tag == "img" => Some(e),
                    _ => None,
                })
            } else {
                Some(el)
            };
            match img_el {
                Some(img_el) => {
                    let atomic = self.image_atomic(img_el, &style);
                    let aw = atomic.w.min(content_w.max(24.0));
                    let ah = if atomic.w > 0.0 {
                        atomic.h * aw / atomic.w
                    } else {
                        atomic.h
                    };
                    let emitted = self.items.len();
                    self.emit_atomic(&atomic, content_x, content_y, aw, ah);
                    self.fix_atomic_radius(emitted, &style, box_x, box_y, box_w, ah);
                    ah
                }
                None => 0.0,
            }
        } else if Self::is_control_tag(&el.tag) {
            match self.control_atomic(el, &style) {
                Some(atomic) => {
                    let aw = atomic.w.min(content_w.max(24.0));
                    let emitted = self.items.len();
                    self.emit_atomic(&atomic, content_x, content_y, aw, atomic.h);
                    self.fix_atomic_radius(emitted, &style, box_x, box_y, box_w, atomic.h);
                    atomic.h
                }
                None => 0.0,
            }
        } else if el.tag == "table" {
            self.layout_table(el, path, &style, content_x, content_y, content_w)
        } else if el.tag == "pre" {
            self.layout_pre(el, &style, content_x, content_y, content_w)
        } else if style.display == Display::Flex {
            self.layout_flex(el, path, &style, content_x, content_y, content_w)
        } else if style.display == Display::Grid {
            self.layout_grid(el, path, &style, content_x, content_y, content_w)
        } else {
            self.layout_children(
                el,
                path,
                &style,
                content_x,
                content_y,
                content_w,
                style.height,
            )
        };
        if el.tag == "form"
            && self
                .form_infos
                .contains_key(&(el as *const Element as usize))
        {
            self.form_stack.pop();
        }
        // Natural (unclamped) content height: the scrollable
        // extent when this box is overflow:auto/scroll with a
        // fixed height.
        let natural_content_h = content_h;
        // Size containment: the used height is determined as
        // if the box were empty (children still lay out and
        // may overflow/paint, or clip under paint
        // containment); `contain-intrinsic-height` stands in
        // as the placeholder. An explicit/forced height (flex
        // or grid stretch, abspos stretch) is a definite size
        // and wins, as does min-height below. Internal table
        // boxes are exempt in the spec; this engine's table
        // box is the <table> element itself, so it is exempt
        // here too. Inline-size containment leaves the block
        // axis content-sized.
        let size_contained = style.contain.size && el.tag != "table";
        let content_h = if size_contained && forced_h.is_none() && style.height.is_none() {
            style.contain_intrinsic_h.unwrap_or(0.0)
        } else {
            forced_h
                .or(style.height)
                .map(|h| h.max(content_h.min(h)))
                .unwrap_or(content_h)
        };
        let content_h = match style.min_height {
            Some(min_h) => content_h.max(min_h),
            None => content_h,
        };
        // Block formatting contexts contain their floats:
        // overflow != visible, floats themselves, abspos boxes,
        // flex/grid containers, and layout/paint containment
        // (an independent formatting context). Other blocks
        // let floats overflow into following content, per CSS.
        let is_bfc = style.overflow_bfc
            || style.contain.layout_or_paint()
            || style.display == Display::InlineBlock
            || style.float != FloatSide::None
            || matches!(style.position, Position::Absolute | Position::Fixed)
            || matches!(style.display, Display::Flex | Display::Grid);
        // A size-contained box does not grow to contain its
        // floats either: its height was fixed as if empty.
        let content_h = if is_bfc && forced_h.is_none() && style.height.is_none() && !size_contained
        {
            let float_bottom = self.floats[floats_before..]
                .iter()
                .map(|f| f.y + f.h - content_y)
                .fold(0.0f32, f32::max);
            content_h.max(float_bottom)
        } else {
            content_h
        };
        let box_h = content_h + style.padding[0] + style.padding[2] + style.border_width * 2.0;
        if pushed_cb {
            let frame = self.cb_stack.pop().expect("cb frame");
            let cb_h = (box_h - style.border_width * 2.0).max(0.0);
            self.process_deferred(frame, cb_h);
        }
        if is_bfc {
            // Floats inside a BFC do not intrude on content
            // outside it.
            self.floats.truncate(floats_before);
        }
        // Scrollable overflow: translate descendants by the
        // clamped caller-held offset, then clip to the padding
        // box below. Translation happens before the clip so
        // the clip rect itself never moves; nested clips and
        // nested scroll boxes inside the slice move with the
        // content (shift_slices shifts their clips too).
        // overflow:hidden/clip axes take no offset and record
        // no ScrollBox: their behavior is unchanged.
        let (eff_x, eff_y) = effective_overflow(style.overflow_x, style.overflow_y);
        let mut pending_scroll_box = None;
        if eff_x.is_user_scrollable() || eff_y.is_user_scrollable() {
            let bw = style.border_width;
            let pad = ClipRect::new(
                (box_x + bw) * self.zoom,
                (box_y + bw) * self.zoom,
                (box_w - bw * 2.0).max(0.0) * self.zoom,
                (box_h - bw * 2.0).max(0.0) * self.zoom,
            );
            let natural_h = (style.padding[0] + natural_content_h + style.padding[2]) * self.zoom;
            let (content_w, content_h) = self.scrollable_extent(clip_start, pad, natural_h);
            let idx = self
                .element_index
                .get(&(el as *const Element as usize))
                .copied()
                .unwrap_or(0);
            let key = format!("{}#{}:{}", el.tag, idx, el.attr("id").unwrap_or(""));
            let (want_x, want_y) = self.scroll_state.get(&key);
            let scroll_x = if eff_x.is_user_scrollable() {
                want_x.clamp(0.0, (content_w - pad.w).max(0.0))
            } else {
                0.0
            };
            let scroll_y = if eff_y.is_user_scrollable() {
                want_y.clamp(0.0, (content_h - pad.h).max(0.0))
            } else {
                0.0
            };
            if scroll_x != 0.0 || scroll_y != 0.0 {
                let end = self.marks();
                self.shift_slices(
                    clip_start,
                    end,
                    -scroll_x / self.zoom,
                    -scroll_y / self.zoom,
                );
                for (_, anchor_y) in &mut self.anchors[anchors_start..] {
                    *anchor_y = (*anchor_y - scroll_y / self.zoom).max(0.0);
                }
                for (_, offset_y) in &mut self.element_offsets[offsets_start..] {
                    *offset_y = (*offset_y - scroll_y / self.zoom).max(0.0);
                }
            }
            pending_scroll_box = Some(ScrollBox {
                key,
                path: self
                    .element_paths
                    .get(&(el as *const Element as usize))
                    .cloned()
                    .unwrap_or_default(),
                x: pad.x,
                y: pad.y,
                w: pad.w,
                h: pad.h,
                content_w,
                content_h,
                scroll_x,
                scroll_y,
                overflow_x: eff_x,
                overflow_y: eff_y,
                z: self.z_key(3),
                clip: None,
                radii: style
                    .border_radius
                    .resolve(box_w, box_h)
                    .inset(bw)
                    .scaled(self.zoom),
            });
        }
        self.apply_overflow_clip(clip_start, &style, box_x, box_y, box_w, box_h);
        if let Some(scroll_box) = pending_scroll_box {
            // Pushed after this box's own clip so the bar itself
            // is not clipped by it; ancestors clip it via
            // apply_overflow_clip's scroll-box pass.
            self.scroll_boxes.push(scroll_box);
        }
        // Border-radius resolves against the border box once
        // its size is final (percentages + overlap scaling);
        // background and border paint follow the outer curve,
        // the overflow clip in apply_overflow_clip follows
        // the inner (padding-box) curve.
        let radii = style.border_radius.resolve(box_w, box_h).scaled(self.zoom);
        if let Some(bg) = style.background {
            self.items.insert(
                insert_at,
                Paint::Fill {
                    x: box_x * self.zoom,
                    y: box_y * self.zoom,
                    w: box_w * self.zoom,
                    h: box_h * self.zoom,
                    color: CssColor {
                        a: (bg.a as f32 * style.opacity.clamp(0.0, 1.0)) as u8,
                        ..bg
                    },
                    radii,
                    z: self.z_key(0),
                    clip: None,
                },
            );
        }
        if style.border_width > 0.0 {
            let base_color = style
                .border_color
                .unwrap_or(CssColor::rgb(0x99, 0x99, 0x99));
            let color = CssColor {
                a: (base_color.a as f32 * style.opacity.clamp(0.0, 1.0)) as u8,
                ..base_color
            };
            let bw = style.border_width;
            if radii.is_zero() {
                for (fx, fy, fw, fh) in [
                    (box_x, box_y, box_w, bw),
                    (box_x, box_y + box_h - bw, box_w, bw),
                    (box_x, box_y, bw, box_h),
                    (box_x + box_w - bw, box_y, bw, box_h),
                ] {
                    self.fill(fx, fy, fw, fh, color);
                }
            } else {
                self.items.push(Paint::Border {
                    x: box_x * self.zoom,
                    y: box_y * self.zoom,
                    w: box_w * self.zoom,
                    h: box_h * self.zoom,
                    width: bw * self.zoom,
                    color,
                    radii,
                    z: self.z_key(0),
                    clip: None,
                });
            }
        }
        self.last_block_box = (box_w, box_h);
        if el.tag == "blockquote" {
            self.fill(
                box_x - 12.0,
                box_y,
                3.0,
                box_h,
                CssColor::rgb(0xf0, 0x64, 0x23),
            );
        }
        style.margin[0] + box_h + style.margin[2]
    }

    /// Block container layout: in-flow blocks and inline runs,
    /// plus floats (out of flow, line boxes shorten around
    /// them), clear, abspos deferral to the containing block,
    /// and relative/sticky shifts. Floats only take effect as
    /// children of a block container (the common case); a
    /// float nested inside inline content stays inline, and
    /// float/clear on flex/grid items is ignored per CSS.
    #[allow(clippy::too_many_arguments)]
    fn layout_children(
        &mut self,
        el: &Element,
        path: &[&Element],
        style: &ComputedStyle,
        x: f32,
        y: f32,
        w: f32,
        container_h: Option<f32>,
    ) -> f32 {
        let mut cursor = y;
        let mut inline: Vec<InlineWord> = Vec::new();
        // ::before generated content opens the inline flow.
        if let Some((text, pseudo_style)) =
            pseudo_content(self.doc, path, style, &PseudoClass::Before)
        {
            self.collect_inline_text(&text, &pseudo_style, None, &mut inline);
        }
        let mut list_index = 0usize;
        // (slice start, slice end, desired dy, natural y, height)
        let mut sticky: Vec<(
            (usize, usize, usize, usize),
            (usize, usize, usize, usize),
            f32,
            f32,
            f32,
        )> = Vec::new();
        for child in &el.children {
            match child {
                Node::Text(text) => {
                    self.collect_inline_text(text, style, None, &mut inline);
                }
                Node::Element(child_el) => {
                    let mut child_path: Vec<&Element> = path.to_vec();
                    child_path.push(child_el);
                    let child_style = self.style_for(&child_path, style);
                    if child_style.display == Display::None {
                        continue;
                    }
                    // Abspos/fixed: out of flow entirely. Inline
                    // content around it keeps flowing (static
                    // position is approximated by the current
                    // cursor, which only matters when no offsets
                    // are given).
                    if matches!(child_style.position, Position::Absolute | Position::Fixed) {
                        self.defer(child_el, &child_path, style, &child_style, x, cursor, w);
                        continue;
                    }
                    // <br clear=...>: flush, then drop below floats.
                    if child_el.tag == "br" && child_style.clear != Clear::None {
                        if !inline.is_empty() {
                            cursor += self.layout_inline(&inline, style, x, cursor, w);
                            inline.clear();
                        }
                        cursor = cursor.max(self.clear_bottom(child_style.clear, x, w));
                        continue;
                    }
                    // Float: shrink-to-fit (or explicit width),
                    // placed against the container edge beside
                    // earlier floats, registered for line-box
                    // shortening. Cursor does not advance.
                    if child_style.float != FloatSide::None {
                        if !inline.is_empty() {
                            cursor += self.layout_inline(&inline, style, x, cursor, w);
                            inline.clear();
                        }
                        let mut fy = cursor.max(self.clear_bottom(child_style.clear, x, w));
                        let padding_lr = child_style.padding[1]
                            + child_style.padding[3]
                            + child_style.border_width * 2.0;
                        let margins_lr = child_style.margin[1] + child_style.margin[3];
                        let content_w = if let Some(cw) = child_style.used_width(w) {
                            cw
                        } else if child_el.tag == "img" {
                            self.image_atomic(child_el, &child_style).w
                        } else {
                            (self.intrinsic_width(child_el, &child_path, style, w) - padding_lr)
                                .max(20.0)
                        }
                        .clamp(20.0, (w - padding_lr - margins_lr).max(20.0));
                        let margin_box_w = content_w + padding_lr + margins_lr;
                        // Stack beside earlier floats; drop below
                        // them when the row is full.
                        let fx = loop {
                            let (li, ri) = self.float_intrusions(x, fy, w, 1.0);
                            let fits =
                                margin_box_w <= w - li - ri + 0.5 || (li == 0.0 && ri == 0.0);
                            if fits {
                                break match child_style.float {
                                    FloatSide::Left => x + li,
                                    _ => x + w - ri - margin_box_w,
                                };
                            }
                            match self.next_float_bottom(x, fy, w) {
                                Some(next) if next > fy => fy = next,
                                _ => {
                                    break match child_style.float {
                                        FloatSide::Left => x,
                                        _ => x + w - margin_box_w,
                                    }
                                }
                            }
                        };
                        let marks = self.marks();
                        let h = self.layout_block_forced(
                            child_el,
                            &child_path,
                            style,
                            fx,
                            fy,
                            w,
                            None,
                            None,
                            Some(content_w),
                        );
                        if child_style.position == Position::Relative {
                            let (dx, dy) = Self::relative_offset(&child_style, w);
                            let end = self.marks();
                            self.shift_slices(marks, end, dx, dy);
                        }
                        self.floats.push(FloatBox {
                            x: fx,
                            y: fy,
                            w: margin_box_w,
                            h,
                            side: child_style.float,
                        });
                        continue;
                    }
                    if matches!(
                        child_style.display,
                        Display::Block | Display::Flex | Display::Grid
                    ) || child_el.tag == "table"
                        || (child_el.tag == "img" && child_style.display != Display::Inline)
                    {
                        if !inline.is_empty() {
                            cursor += self.layout_inline(&inline, style, x, cursor, w);
                            inline.clear();
                        }
                        if child_style.clear != Clear::None {
                            cursor = cursor.max(self.clear_bottom(child_style.clear, x, w));
                        }
                        let marker = if child_el.tag == "li" {
                            list_index += 1;
                            if el.tag == "ol" {
                                Some(format!("{list_index}."))
                            } else {
                                Some("\u{2022}".to_string())
                            }
                        } else {
                            None
                        };
                        // A BFC block narrows beside floats
                        // instead of sliding under them; a
                        // layout/paint containment box (an
                        // independent formatting context) does
                        // the same.
                        let (bx, bw) =
                            if child_style.overflow_bfc || child_style.contain.layout_or_paint() {
                                let (li, ri) = self.float_intrusions(x, cursor, w, 1.0);
                                (x + li, (w - li - ri).max(40.0))
                            } else {
                                (x, w)
                            };
                        let marks = self.marks();
                        let natural_y = cursor;
                        let h = self.layout_block(
                            child_el,
                            &child_path,
                            style,
                            bx,
                            cursor,
                            bw,
                            marker.as_deref(),
                        );
                        match child_style.position {
                            Position::Relative => {
                                let (dx, dy) = Self::relative_offset(&child_style, w);
                                let end = self.marks();
                                self.shift_slices(marks, end, dx, dy);
                            }
                            Position::Sticky => {
                                // At scroll 0 a sticky box with a
                                // top offset is pushed down to
                                // that offset if it would start
                                // above it, capped by the
                                // container bottom (applied after
                                // the container height is known).
                                // Scroll-aware sticking needs a
                                // scroll offset in the display
                                // list; labeled limit.
                                if let Some(top) = child_style.offsets[0] {
                                    let dy = (top.resolve(w) - natural_y).max(0.0);
                                    if dy > 0.0 {
                                        sticky.push((marks, self.marks(), dy, natural_y, h));
                                    }
                                }
                            }
                            _ => {}
                        }
                        cursor += h;
                    } else {
                        self.record_anchor(child_el, cursor);
                        self.collect_inline_element(
                            child_el,
                            &child_path,
                            style,
                            None,
                            (x, cursor),
                            &mut inline,
                        );
                    }
                }
            }
        }
        // ::after generated content closes the inline flow.
        if let Some((text, pseudo_style)) =
            pseudo_content(self.doc, path, style, &PseudoClass::After)
        {
            self.collect_inline_text(&text, &pseudo_style, None, &mut inline);
        }
        if !inline.is_empty() {
            cursor += self.layout_inline(&inline, style, x, cursor, w);
        }
        let container_bottom = y + container_h.unwrap_or(cursor - y).max(cursor - y);
        for (start, end, dy, natural_y, h) in sticky {
            let max_dy = (container_bottom - h - natural_y).max(0.0);
            self.shift_slices(start, end, 0.0, dy.min(max_dy));
        }
        cursor - y
    }

    /// Shift paint/link/control slices emitted since the given
    /// marks by (dx, dy) in unzoomed coordinates.
    fn shift_slices(
        &mut self,
        start: (usize, usize, usize, usize),
        end: (usize, usize, usize, usize),
        dx: f32,
        dy: f32,
    ) {
        if dx == 0.0 && dy == 0.0 {
            return;
        }
        let (dx, dy) = (dx * self.zoom, dy * self.zoom);
        for item in &mut self.items[start.0..end.0] {
            match item {
                Paint::Fill { x, y, clip, .. }
                | Paint::Border { x, y, clip, .. }
                | Paint::Text { x, y, clip, .. }
                | Paint::Image { x, y, clip, .. }
                | Paint::Control { x, y, clip, .. } => {
                    *x += dx;
                    *y += dy;
                    if let Some(clip) = clip {
                        clip.shift(dx, dy);
                    }
                }
            }
        }
        for link in &mut self.links[start.1..end.1] {
            link.x += dx;
            link.y += dy;
        }
        for control in &mut self.controls[start.2..end.2] {
            control.x += dx;
            control.y += dy;
        }
        for b in &mut self.scroll_boxes[start.3..end.3] {
            b.x += dx;
            b.y += dy;
            if let Some(clip) = &mut b.clip {
                clip.shift(dx, dy);
            }
        }
    }

    /// Extend an item's background/border fills from natural
    /// height `ih` to stretched height `target` (both unzoomed,
    /// relative to the item's top at slice start). Fills that
    /// span the full height grow; bottom-edge fills move down.
    fn stretch_slice(
        &mut self,
        start: (usize, usize, usize, usize),
        end: (usize, usize, usize, usize),
        ih: f32,
        target: f32,
    ) {
        if target <= ih {
            return;
        }
        // Item top in zoomed coords: first fill's y, if any.
        let top = self.items[start.0..end.0].iter().find_map(|p| match p {
            Paint::Fill { y, .. } => Some(*y),
            _ => None,
        });
        let Some(top) = top else { return };
        let ih_z = ih * self.zoom;
        let target_z = target * self.zoom;
        for b in &mut self.scroll_boxes[start.3..end.3] {
            let rel_y = b.y - top;
            if (rel_y + b.h - ih_z).abs() < 2.0 && b.h > ih_z * 0.5 {
                b.h = target_z - rel_y;
                b.content_h = b.content_h.max(b.h);
            }
        }
        for item in &mut self.items[start.0..end.0] {
            if let Some(clip) = item.clip_mut() {
                let rel_y = clip.y - top;
                if (rel_y + clip.h - ih_z).abs() < 2.0 && clip.h > ih_z * 0.5 {
                    clip.h = target_z - rel_y;
                    // The rounded shape of a stretched overflow
                    // box grows with it (its radii were resolved
                    // against the natural height; percentages
                    // against the stretched height are not
                    // re-resolved -- labeled approximation).
                    for shape in clip.shapes.iter_mut().flatten() {
                        let shape_rel_y = shape.y - top;
                        if (shape_rel_y + shape.h - ih_z).abs() < 2.0 && shape.h > ih_z * 0.5 {
                            shape.h = target_z - shape_rel_y;
                        }
                    }
                }
            }
            if let Paint::Border { y, h, .. } = item {
                let rel_y = *y - top;
                if (rel_y + *h - ih_z).abs() < 2.0 && *h > ih_z * 0.5 {
                    *h = target_z - rel_y;
                }
            }
            if let Paint::Fill { y, h, .. } = item {
                let rel_y = *y - top;
                if (rel_y + *h - ih_z).abs() < 2.0 && *h > ih_z * 0.5 {
                    // Background / side borders spanning full height.
                    *h = target_z - rel_y;
                } else if (rel_y + *h - ih_z).abs() < 2.0 && rel_y > ih_z * 0.5 {
                    // Bottom border.
                    *y += target_z - ih_z;
                }
            }
        }
    }

    fn marks(&self) -> (usize, usize, usize, usize) {
        (
            self.items.len(),
            self.links.len(),
            self.controls.len(),
            self.scroll_boxes.len(),
        )
    }

    /// Scrollable content extent (zoomed) of the slice emitted
    /// since `start`, measured from the padding-box origin.
    /// Paint bounds already clipped by a nested overflow box
    /// count only where they paint, so inner clipped content
    /// does not inflate the outer scroll range. Negative
    /// (left/top) overflow is not scrollable in LTR and is
    /// clipped away, as in browsers. Text width uses the
    /// approximate measure; block backgrounds/borders (the
    /// usual extent) are exact.
    fn scrollable_extent(
        &self,
        start: (usize, usize, usize, usize),
        pad: ClipRect,
        natural_h: f32,
    ) -> (f32, f32) {
        let mut right = pad.right();
        let mut bottom = pad.y + natural_h.max(pad.h);
        let mut grow = |bounds: ClipRect, clip: Option<ClipRect>| {
            let visible = match clip {
                Some(clip) => bounds.intersect(clip),
                None => bounds,
            };
            if visible.w > 0.0 && visible.h > 0.0 {
                right = right.max(visible.right());
                bottom = bottom.max(visible.bottom());
            }
        };
        for item in &self.items[start.0..] {
            grow(paint_bounds(item), item.clip());
        }
        for link in &self.links[start.1..] {
            grow(ClipRect::new(link.x, link.y, link.w, link.h), None);
        }
        for control in &self.controls[start.2..] {
            grow(
                ClipRect::new(control.x, control.y, control.w, control.h),
                None,
            );
        }
        for b in &self.scroll_boxes[start.3..] {
            grow(ClipRect::new(b.x, b.y, b.w, b.h), b.clip);
        }
        ((right - pad.x).max(pad.w), (bottom - pad.y).max(pad.h))
    }

    /// Clip descendant paint emitted since `start` to this
    /// box's padding box (border box minus border widths;
    /// CSS clips overflow at the padding edge, so children
    /// never paint over the border). Nested overflow boxes
    /// intersect: the inner box applies its clip first, then
    /// each ancestor intersects its own. Link/control hit
    /// boxes shrink to the same rect so clipped-away parts
    /// are not clickable. A visible axis paired with a
    /// scrollable axis computes to `auto` (clips); `clip`
    /// paired with `visible` clips only its own axis, modeled
    /// with a large finite span on the other axis.
    #[allow(clippy::too_many_arguments)]
    fn apply_overflow_clip(
        &mut self,
        start: (usize, usize, usize, usize),
        style: &ComputedStyle,
        box_x: f32,
        box_y: f32,
        box_w: f32,
        box_h: f32,
    ) {
        let (eff_x, eff_y) = effective_overflow(style.overflow_x, style.overflow_y);
        // Paint containment clips contents (ink and scrollable
        // overflow alike) to the padding box, corner clipping
        // included: exactly `overflow: visible` computing to
        // `clip` on both axes at used-value time, while
        // hidden/auto/scroll keep their own mechanism (the
        // scroll box recorded by the caller is untouched).
        let clip_x = eff_x != Overflow::Visible || style.contain.paint;
        let clip_y = eff_y != Overflow::Visible || style.contain.paint;
        if !clip_x && !clip_y {
            return;
        }
        const SPAN: f32 = 1_000_000.0;
        let bw = style.border_width;
        // Rounded padding-box shape: inner radii are the
        // outer curve shrunk by the border width. One-axis
        // clipping keeps the curve only on the clipped axis.
        let shape = RoundedClip {
            x: (box_x + bw) * self.zoom,
            y: (box_y + bw) * self.zoom,
            w: (box_w - bw * 2.0).max(0.0) * self.zoom,
            h: (box_h - bw * 2.0).max(0.0) * self.zoom,
            radii: style
                .border_radius
                .resolve(box_w, box_h)
                .inset(bw)
                .scaled(self.zoom),
            clip_x,
            clip_y,
        };
        let rect = ClipRect::new(
            if clip_x {
                (box_x + bw) * self.zoom
            } else {
                -SPAN
            },
            if clip_y {
                (box_y + bw) * self.zoom
            } else {
                -SPAN
            },
            if clip_x {
                (box_w - bw * 2.0).max(0.0) * self.zoom
            } else {
                SPAN * 2.0
            },
            if clip_y {
                (box_h - bw * 2.0).max(0.0) * self.zoom
            } else {
                SPAN * 2.0
            },
        )
        .with_shape(shape);
        for item in &mut self.items[start.0..] {
            let clip = item.clip_mut();
            *clip = Some(match *clip {
                Some(existing) => existing.intersect(rect),
                None => rect,
            });
        }
        for link in &mut self.links[start.1..] {
            let hit = ClipRect::new(link.x, link.y, link.w, link.h).intersect(rect);
            link.x = hit.x;
            link.y = hit.y;
            link.w = hit.w;
            link.h = hit.h;
        }
        for control in &mut self.controls[start.2..] {
            let hit = ClipRect::new(control.x, control.y, control.w, control.h).intersect(rect);
            control.x = hit.x;
            control.y = hit.y;
            control.w = hit.w;
            control.h = hit.h;
        }
        // Nested scrollers paint/hit only inside this clip too.
        for b in &mut self.scroll_boxes[start.3..] {
            b.clip = Some(match b.clip {
                Some(existing) => existing.intersect(rect),
                None => rect,
            });
        }
    }

    /// Estimated shrink-to-fit width for a flex/grid item.
    fn intrinsic_width(
        &self,
        el: &Element,
        path: &[&Element],
        parent: &ComputedStyle,
        avail: f32,
    ) -> f32 {
        let style = self.style_for(path, parent);
        if let Some(w) = style.used_width(avail) {
            // A px component carries its padding with it (the
            // pre-calc plain-length behavior); a pure
            // percentage did not, and still does not.
            return if style.width.is_some() {
                w + style.padding[1] + style.padding[3]
            } else {
                w
            };
        }
        // Size/inline-size containment: intrinsic inline size
        // is determined as if the element had no content
        // (replaced elements count as 0x0 with no ratio), so
        // shrink-to-fit, float, abspos, flex/grid track and
        // inline-block sizing see only padding, border,
        // min-width and the contain-intrinsic placeholder.
        // No effect on non-atomic inline boxes or tables.
        let active = style.active_contain();
        if (active.size || active.inline_size) && el.tag != "table" {
            let placeholder = style
                .contain_intrinsic_w
                .unwrap_or(0.0)
                .max(style.min_width.unwrap_or(0.0));
            return (placeholder + style.padding[1] + style.padding[3] + style.border_width * 2.0)
                .clamp(24.0, avail.max(24.0));
        }
        if el.tag == "img" {
            return self.image_atomic(el, &style).w.min(avail.max(24.0));
        }
        if Self::is_control_tag(&el.tag) {
            return self
                .control_atomic(el, &style)
                .map(|a| a.w)
                .unwrap_or(0.0)
                .min(avail.max(24.0));
        }
        // Text estimate: longest line of own text, capped.
        let text = collapse_ws(&el.text_content());
        let mut est = if text.is_empty() {
            0.0
        } else {
            self.measure_str(&text, &style)
        };
        // Block children: widest child wins (flex row: sum).
        let mut child_max = 0.0f32;
        let mut child_sum = 0.0f32;
        for child in &el.children {
            if let Node::Element(child_el) = child {
                let mut child_path: Vec<&Element> = path.to_vec();
                child_path.push(child_el);
                let cw = self.intrinsic_width(child_el, &child_path, &style, avail);
                child_max = child_max.max(cw);
                child_sum += cw;
            }
        }
        // Inline content (label/span/link with controls + text):
        // shrink-to-fit is the sum of inline pieces.
        let has_block_child = el.children.iter().any(|c| match c {
            Node::Element(child_el) => {
                let mut child_path: Vec<&Element> = path.to_vec();
                child_path.push(child_el);
                matches!(
                    self.style_for(&child_path, &style).display,
                    Display::Block | Display::Flex | Display::Grid
                )
            }
            Node::Text(_) => false,
        });
        if !has_block_child && !el.children.is_empty() {
            let mut sum = 0.0f32;
            for child in &el.children {
                match child {
                    Node::Text(t) => {
                        let t = collapse_ws(t);
                        if !t.is_empty() {
                            sum += self.measure_str(&t, &style) + style.font_size * 0.3;
                        }
                    }
                    Node::Element(child_el) => {
                        let mut child_path: Vec<&Element> = path.to_vec();
                        child_path.push(child_el);
                        sum += self.intrinsic_width(child_el, &child_path, &style, avail)
                            + style.font_size * 0.3;
                    }
                }
            }
            est = est.max(sum);
        }
        if style.display == Display::Flex
            && matches!(
                style.flex_direction,
                FlexDirection::Row | FlexDirection::RowReverse
            )
        {
            let gaps = style.gap_col
                * (el
                    .children
                    .iter()
                    .filter(|c| matches!(c, Node::Element(_)))
                    .count()
                    .saturating_sub(1)) as f32;
            est = est.max(child_sum + gaps);
        } else if child_max > 0.0 {
            // Prefer child structure over flattened text when the
            // element is a container.
            est = child_max.max(est.min(avail));
            if has_block_child {
                est = child_max;
            }
        }
        (est + style.padding[1] + style.padding[3] + style.border_width * 2.0)
            .clamp(24.0, avail.max(24.0))
    }

    /// Flex container layout (subset: row/column + reverses,
    /// wrap, justify, align, gap, grow/shrink/basis, order).
    fn layout_flex(
        &mut self,
        el: &Element,
        path: &[&Element],
        style: &ComputedStyle,
        x: f32,
        y: f32,
        w: f32,
    ) -> f32 {
        struct Item<'a> {
            el: Option<&'a Element>,
            path: Vec<&'a Element>,
            style: ComputedStyle,
            text: Option<String>,
        }
        let mut items: Vec<Item> = Vec::new();
        for child in &el.children {
            match child {
                Node::Text(text) => {
                    let t = collapse_ws(text);
                    if !t.is_empty() {
                        items.push(Item {
                            el: None,
                            path: path.to_vec(),
                            style: style.clone(),
                            text: Some(t),
                        });
                    }
                }
                Node::Element(child_el) => {
                    let mut child_path: Vec<&Element> = path.to_vec();
                    child_path.push(child_el);
                    let child_style = self.style_for(&child_path, style);
                    if child_style.display == Display::None {
                        continue;
                    }
                    if Self::is_control_tag(&child_el.tag)
                        && self.control_atomic(child_el, &child_style).is_none()
                    {
                        continue; // hidden input
                    }
                    if matches!(child_style.position, Position::Absolute | Position::Fixed) {
                        // Abspos children of a flex container are
                        // out of flow (float/clear ignored here).
                        self.defer(child_el, &child_path, style, &child_style, x, y, w);
                        continue;
                    }
                    items.push(Item {
                        el: Some(child_el),
                        path: child_path,
                        style: child_style,
                        text: None,
                    });
                }
            }
        }
        items.sort_by_key(|item| item.style.order);
        let column = matches!(
            style.flex_direction,
            FlexDirection::Column | FlexDirection::ColumnReverse
        );
        let reverse = matches!(
            style.flex_direction,
            FlexDirection::RowReverse | FlexDirection::ColumnReverse
        );
        if items.is_empty() {
            return 0.0;
        }
        if column {
            // Main axis vertical. Width per align; grow shares
            // explicit container height.
            let mut widths: Vec<f32> = items
                .iter()
                .map(|item| {
                    let align = item.style.align_self.unwrap_or(style.align_items);
                    match item.el {
                        Some(child_el) if align != AlignItems::Stretch => {
                            self.intrinsic_width(child_el, &item.path, style, w)
                        }
                        _ => w,
                    }
                })
                .collect();
            if reverse {
                items.reverse();
                widths.reverse();
            }
            // First pass natural heights (needed for grow math
            // only when container height is explicit; otherwise
            // heights are whatever content needs).
            let total_gap = style.gap_row * (items.len().saturating_sub(1)) as f32;
            let mut cursor = y;
            let mut placed: Vec<(usize, usize, usize, usize, f32, f32)> = Vec::new();
            for (i, item) in items.iter().enumerate() {
                let align = item.style.align_self.unwrap_or(style.align_items);
                let iw = widths[i].min(w);
                let ix = match align {
                    AlignItems::Center => x + (w - iw) / 2.0,
                    AlignItems::End => x + (w - iw),
                    _ => x,
                };
                let marks = self.marks();
                let h = match (&item.el, &item.text) {
                    (Some(child_el), _) => {
                        self.layout_block(child_el, &item.path, style, ix, cursor, iw, None)
                    }
                    (None, Some(text)) => {
                        let mut words = Vec::new();
                        self.collect_inline_text(text, style, None, &mut words);
                        self.layout_inline(&words, style, ix, cursor, iw)
                    }
                    _ => 0.0,
                };
                self.shift_relative(marks, &item.style, w);
                placed.push((marks.0, marks.1, marks.2, marks.3, cursor, h));
                cursor += h + style.gap_row;
            }
            let natural = (cursor - style.gap_row - y).max(0.0);
            // Grow into explicit container height: shift later
            // items down and extend each growing item's
            // background fill (content itself is top-aligned,
            // matching align-items:flex-start on the cross axis;
            // documented subset behavior).
            if let Some(container_h) = style.height {
                let free = container_h - natural;
                let total_grow: f32 = items.iter().map(|i| i.style.flex_grow).sum();
                if free > 0.0 && total_grow > 0.0 {
                    let mut shift = 0.0f32;
                    for (i, item) in items.iter().enumerate() {
                        let (ia, la, ca, sa, _iy, _ih) = placed[i];
                        if shift != 0.0 {
                            let end = placed
                                .get(i + 1)
                                .map(|p| (p.0, p.1, p.2, p.3))
                                .unwrap_or_else(|| self.marks());
                            self.shift_slices((ia, la, ca, sa), end, 0.0, shift);
                        }
                        if item.style.flex_grow > 0.0 {
                            let extra = free * item.style.flex_grow / total_grow;
                            if let Some(Paint::Fill { h: fh, .. }) = self.items.get_mut(ia) {
                                *fh += extra * self.zoom;
                            }
                            shift += extra;
                        }
                    }
                    return container_h.max(natural);
                }
                // justify-content distributes leftover main-axis
                // space when nothing grows.
                let leftover = container_h - natural;
                if leftover > 0.0 && !placed.is_empty() {
                    let n = placed.len() as f32;
                    let (start_off, extra) = match style.justify {
                        Justify::Center => (leftover / 2.0, 0.0),
                        Justify::End => (leftover, 0.0),
                        Justify::SpaceBetween if placed.len() > 1 => (0.0, leftover / (n - 1.0)),
                        Justify::SpaceAround => {
                            let unit = leftover / n;
                            (unit / 2.0, unit)
                        }
                        Justify::SpaceEvenly => {
                            let unit = leftover / (n + 1.0);
                            (unit, unit)
                        }
                        _ => (0.0, 0.0),
                    };
                    if start_off != 0.0 || extra != 0.0 {
                        for (i, &(ia, la, ca, sa, _iy, _ih)) in placed.iter().enumerate() {
                            let dy = start_off + extra * i as f32;
                            if dy != 0.0 {
                                let end = placed
                                    .get(i + 1)
                                    .map(|p| (p.0, p.1, p.2, p.3))
                                    .unwrap_or_else(|| self.marks());
                                self.shift_slices((ia, la, ca, sa), end, 0.0, dy);
                            }
                        }
                    }
                    return container_h.max(natural);
                }
            }
            let _ = total_gap;
            return natural;
        }
        // Row direction.
        let mut bases: Vec<f32> = items
            .iter()
            .map(|item| {
                let base = if let Some(b) = item.style.used_flex_basis(w) {
                    b
                } else if let Some(cw) = item.style.used_width(w) {
                    cw
                } else {
                    match item.el {
                        Some(child_el) => self.intrinsic_width(child_el, &item.path, style, w),
                        None => {
                            let text = item.text.as_deref().unwrap_or("");
                            self.measure_str(text, style).clamp(24.0, w.max(24.0))
                        }
                    }
                };
                let mut base = base.max(24.0);
                if let Some(max) = item.style.max_width {
                    base = base.min(max);
                }
                if let Some(min) = item.style.min_width {
                    base = base.max(min);
                }
                base
            })
            .collect();
        if reverse {
            items.reverse();
            bases.reverse();
        }
        // Split into lines.
        let mut lines: Vec<Vec<usize>> = Vec::new();
        let mut line: Vec<usize> = Vec::new();
        let mut line_w = 0.0f32;
        for i in 0..items.len() {
            let outer = bases[i] + items[i].style.margin[1] + items[i].style.margin[3];
            let gap = if line.is_empty() { 0.0 } else { style.gap_col };
            if style.flex_wrap && !line.is_empty() && line_w + gap + outer > w {
                lines.push(std::mem::take(&mut line));
                line_w = 0.0;
            }
            let gap = if line.is_empty() { 0.0 } else { style.gap_col };
            line_w += gap + outer;
            line.push(i);
        }
        if !line.is_empty() {
            lines.push(line);
        }
        let mut cursor_y = y;
        // (line start marks, line end marks, line height) and
        // per-item slices, for the align-content post-pass.
        let mut line_ranges: Vec<(
            (usize, usize, usize, usize),
            (usize, usize, usize, usize),
            f32,
        )> = Vec::new();
        let mut flex_items: Vec<(
            usize,
            (usize, usize, usize, usize),
            (usize, usize, usize, usize),
            f32,
            AlignItems,
            bool,
        )> = Vec::new();
        for (line_idx, line) in lines.iter().enumerate() {
            let line_start_marks = self.marks();
            let gaps = style.gap_col * (line.len().saturating_sub(1)) as f32;
            let outer_sum: f32 = line
                .iter()
                .map(|&i| bases[i] + items[i].style.margin[1] + items[i].style.margin[3])
                .sum();
            let free = w - outer_sum - gaps;
            let mut widths: Vec<f32> = line.iter().map(|&i| bases[i]).collect();
            if free > 0.0 {
                let total_grow: f32 = line.iter().map(|&i| items[i].style.flex_grow).sum();
                if total_grow > 0.0 {
                    for (k, &i) in line.iter().enumerate() {
                        widths[k] += free * items[i].style.flex_grow / total_grow;
                    }
                }
            } else if free < 0.0 {
                // Iterative shrink: items at their floor stop
                // shrinking and the deficit redistributes.
                let floors: Vec<f32> = line
                    .iter()
                    .map(|&i| {
                        let floor = match items[i].el {
                            Some(e) if e.tag == "img" || Self::is_control_tag(&e.tag) => bases[i],
                            _ => items[i].style.min_width.unwrap_or(40.0),
                        };
                        floor.min(bases[i])
                    })
                    .collect();
                let mut deficit = -free;
                for _ in 0..8 {
                    if deficit <= 0.5 {
                        break;
                    }
                    let total_shrink: f32 = line
                        .iter()
                        .enumerate()
                        .filter(|(k, _)| widths[*k] > floors[*k] + 0.5)
                        .map(|(k, &i)| items[i].style.flex_shrink * bases[i].max(widths[k]))
                        .sum();
                    if total_shrink <= 0.0 {
                        break;
                    }
                    let mut applied = 0.0f32;
                    for (k, &i) in line.iter().enumerate() {
                        if widths[k] <= floors[k] + 0.5 {
                            continue;
                        }
                        let cut = deficit * (items[i].style.flex_shrink * bases[i].max(widths[k]))
                            / total_shrink;
                        let new_w = (widths[k] - cut).max(floors[k]);
                        applied += widths[k] - new_w;
                        widths[k] = new_w;
                    }
                    if applied <= 0.5 {
                        break;
                    }
                    deficit -= applied;
                }
            }
            let used: f32 = widths.iter().sum::<f32>()
                + line
                    .iter()
                    .map(|&i| items[i].style.margin[1] + items[i].style.margin[3])
                    .sum::<f32>()
                + gaps;
            let leftover = (w - used).max(0.0);
            let (mut cursor_x, extra_gap) = match style.justify {
                Justify::Start | Justify::Stretch => (x, 0.0),
                Justify::Center => (x + leftover / 2.0, 0.0),
                Justify::End => (x + leftover, 0.0),
                Justify::SpaceBetween => (
                    x,
                    if line.len() > 1 {
                        leftover / (line.len() - 1) as f32
                    } else {
                        0.0
                    },
                ),
                Justify::SpaceAround => {
                    let unit = leftover / line.len().max(1) as f32;
                    (x + unit / 2.0, unit)
                }
                Justify::SpaceEvenly => {
                    let unit = leftover / (line.len() + 1) as f32;
                    (x + unit, unit)
                }
            };
            // Layout items, then align on the cross axis.
            let mut placed: Vec<(usize, (usize, usize, usize, usize), f32, f32, f32)> = Vec::new();
            let mut line_h = 0.0f32;
            for (k, &i) in line.iter().enumerate() {
                let item = &items[i];
                let marks = self.marks();
                let h = match (&item.el, &item.text) {
                    (Some(child_el), _) => self.layout_block(
                        child_el, &item.path, style, cursor_x, cursor_y, widths[k], None,
                    ),
                    (None, Some(text)) => {
                        let mut words = Vec::new();
                        self.collect_inline_text(text, style, None, &mut words);
                        self.layout_inline(&words, style, cursor_x, cursor_y, widths[k])
                    }
                    _ => 0.0,
                };
                line_h = line_h.max(h);
                placed.push((i, marks, cursor_x, widths[k], h));
                cursor_x += widths[k]
                    + item.style.margin[1]
                    + item.style.margin[3]
                    + style.gap_col
                    + extra_gap;
            }
            let placed_end = self.marks();
            for (pi, (i, marks, ix, iw, ih)) in placed.iter().enumerate() {
                let (i, marks, ix, iw, ih) = (*i, *marks, *ix, *iw, *ih);
                let end = placed.get(pi + 1).map(|p| p.1).unwrap_or(placed_end);
                let item = &items[i];
                let align = item.style.align_self.unwrap_or(style.align_items);
                match align {
                    AlignItems::Center => self.shift_slices(marks, end, 0.0, (line_h - ih) / 2.0),
                    AlignItems::End => self.shift_slices(marks, end, 0.0, line_h - ih),
                    AlignItems::Stretch => {
                        if ih < line_h && item.style.height.is_none() {
                            if let Some(child_el) = item.el {
                                // Re-layout taller: remove only this
                                // item's slice is not possible in
                                // place (later items follow), so
                                // extend its background fill if the
                                // first paint is one.
                                let _ = (child_el, ix, iw);
                                self.stretch_slice(marks, end, ih, line_h);
                            }
                        }
                    }
                    AlignItems::Start => {}
                }
                if item.style.position == Position::Relative {
                    let (dx, dy) = Self::relative_offset(&item.style, w);
                    self.shift_slices(marks, end, dx, dy);
                }
            }
            for (pi, (i, marks, _ix, _iw, ih)) in placed.iter().enumerate() {
                let end = placed.get(pi + 1).map(|p| p.1).unwrap_or(placed_end);
                let align = items[*i].style.align_self.unwrap_or(style.align_items);
                flex_items.push((
                    line_idx,
                    *marks,
                    end,
                    *ih,
                    align,
                    items[*i].style.height.is_some(),
                ));
            }
            line_ranges.push((line_start_marks, self.marks(), line_h));
            cursor_y += line_h + style.gap_row;
        }
        let natural = (cursor_y - style.gap_row - y).max(0.0);
        // align-content: distribute leftover cross-axis space
        // between wrap lines when the container height is
        // definite. Single-line containers are unaffected (spec).
        if let Some(container_h) = style.height {
            let leftover = container_h - natural;
            if leftover > 0.0 && line_ranges.len() > 1 {
                let n = line_ranges.len() as f32;
                let (start_off, extra, stretch_each) = match style.align_content {
                    Justify::Center => (leftover / 2.0, 0.0, 0.0),
                    Justify::End => (leftover, 0.0, 0.0),
                    Justify::SpaceBetween => (0.0, leftover / (n - 1.0), 0.0),
                    Justify::SpaceAround => {
                        let unit = leftover / n;
                        (unit / 2.0, unit, 0.0)
                    }
                    Justify::SpaceEvenly => {
                        let unit = leftover / (n + 1.0);
                        (unit, unit, 0.0)
                    }
                    Justify::Stretch => (0.0, leftover / n, leftover / n),
                    Justify::Start => (0.0, 0.0, 0.0),
                };
                for (idx, (start, end, line_h)) in line_ranges.iter().enumerate() {
                    let dy = start_off + extra * idx as f32;
                    if dy != 0.0 {
                        self.shift_slices(*start, *end, 0.0, dy);
                    }
                    if stretch_each > 0.0 {
                        for (li, marks, iend, ih, align, has_height) in &flex_items {
                            if *li == idx
                                && *align == AlignItems::Stretch
                                && !has_height
                                && *ih <= *line_h
                            {
                                self.stretch_slice(*marks, *iend, *ih, line_h + stretch_each);
                            }
                        }
                    }
                }
                return container_h.max(natural);
            }
        }
        natural
    }
    /// Grid container layout: explicit px/%/fr/auto tracks,
    /// `grid-template-areas` + `grid-area` names, explicit line
    /// placement (`grid-column: 2 / span 2`, negative lines),
    /// auto-placement (row/column flow, dense), spans, gap,
    /// justify/align content + items/self.
    fn layout_grid(
        &mut self,
        el: &Element,
        path: &[&Element],
        style: &ComputedStyle,
        x: f32,
        y: f32,
        w: f32,
    ) -> f32 {
        struct Item<'a> {
            el: &'a Element,
            path: Vec<&'a Element>,
            style: ComputedStyle,
            col: usize,
            row: usize,
            col_span: usize,
            row_span: usize,
        }
        // Named areas: name -> (col, row, col_span, row_span).
        let area_cols = style.grid_areas.iter().map(|r| r.len()).max().unwrap_or(0);
        let mut areas: std::collections::HashMap<String, (usize, usize, usize, usize)> =
            std::collections::HashMap::new();
        for (r, row) in style.grid_areas.iter().enumerate() {
            for (c, name) in row.iter().enumerate() {
                if name == "." || name.is_empty() {
                    continue;
                }
                let e = areas.entry(name.clone()).or_insert((c, r, 1, 1));
                e.2 = e.2.max(c + 1 - e.0);
                e.3 = e.3.max(r + 1 - e.1);
            }
        }
        let known_cols = style.grid_cols.len().max(area_cols).max(1);
        let known_rows = style.grid_rows.len().max(style.grid_areas.len());

        // Collect items (order-modified document order).
        let mut raw: Vec<(&Element, Vec<&Element>, ComputedStyle)> = Vec::new();
        for child in &el.children {
            let Node::Element(child_el) = child else {
                continue;
            };
            let mut child_path: Vec<&Element> = path.to_vec();
            child_path.push(child_el);
            let child_style = self.style_for(&child_path, style);
            if child_style.display == Display::None {
                continue;
            }
            if Self::is_control_tag(&child_el.tag)
                && self.control_atomic(child_el, &child_style).is_none()
            {
                continue;
            }
            if matches!(child_style.position, Position::Absolute | Position::Fixed) {
                self.defer(child_el, &child_path, style, &child_style, x, y, w);
                continue;
            }
            raw.push((child_el, child_path, child_style));
        }
        if raw.is_empty() {
            return 0.0;
        }
        raw.sort_by_key(|(_, _, s)| s.order);

        // Resolve each item's definite position/spans.
        fn resolve_axis(
            start: Option<i32>,
            end: Option<i32>,
            span: usize,
            known: usize,
        ) -> (Option<usize>, usize) {
            let line_pos = |line: i32| -> i32 {
                if line > 0 {
                    line - 1
                } else {
                    known as i32 + 1 + line
                }
            };
            let span = span.clamp(1, 24);
            match (start, end) {
                (Some(a), Some(b)) => {
                    let (mut pa, mut pb) = (line_pos(a), line_pos(b));
                    if pb < pa {
                        std::mem::swap(&mut pa, &mut pb);
                    }
                    let span = if pb > pa { (pb - pa) as usize } else { 1 };
                    (Some(pa.max(0) as usize), span.clamp(1, 24))
                }
                (Some(a), None) => (Some(line_pos(a).max(0) as usize), span),
                (None, Some(b)) => {
                    let pb = line_pos(b);
                    (Some((pb - span as i32).max(0) as usize), span)
                }
                (None, None) => (None, span),
            }
        }
        struct Pending<'a> {
            el: &'a Element,
            path: Vec<&'a Element>,
            style: ComputedStyle,
            col: Option<usize>,
            row: Option<usize>,
            col_span: usize,
            row_span: usize,
        }
        let mut pending: Vec<Pending> = raw
            .into_iter()
            .map(|(el, path, st)| {
                if let Some((c, r, cs, rs)) =
                    st.grid_area.as_ref().and_then(|n| areas.get(n).copied())
                {
                    return Pending {
                        el,
                        path,
                        style: st,
                        col: Some(c),
                        row: Some(r),
                        col_span: cs,
                        row_span: rs,
                    };
                }
                let (col, col_span) = resolve_axis(
                    st.grid_col_start,
                    st.grid_col_end,
                    st.grid_col_span,
                    known_cols,
                );
                let (row, row_span) = resolve_axis(
                    st.grid_row_start,
                    st.grid_row_end,
                    st.grid_row_span,
                    known_rows,
                );
                Pending {
                    el,
                    path,
                    style: st,
                    col,
                    row,
                    col_span,
                    row_span,
                }
            })
            .collect();

        // Placement with occupancy. Definite items first, then
        // axis-locked, then auto (cursor unless dense).
        let mut occupied: Vec<Vec<bool>> = Vec::new();
        let ensure = |occupied: &mut Vec<Vec<bool>>, row: usize, col: usize| {
            while occupied.len() <= row {
                occupied.push(Vec::new());
            }
            for r in occupied.iter_mut() {
                if r.len() <= col {
                    r.resize(col + 1, false);
                }
            }
        };
        let fits = |occupied: &Vec<Vec<bool>>, row: usize, col: usize, rs: usize, cs: usize| {
            (0..rs).all(|dr| {
                (0..cs).all(|dc| {
                    !occupied
                        .get(row + dr)
                        .and_then(|r| r.get(col + dc))
                        .copied()
                        .unwrap_or(false)
                })
            })
        };
        let mut items: Vec<Item> = Vec::new();
        macro_rules! place {
            ($p:expr, $col:expr, $row:expr) => {{
                let p = $p;
                let (col, row) = ($col, $row);
                ensure(&mut occupied, row + p.row_span - 1, col + p.col_span - 1);
                for dr in 0..p.row_span {
                    for dc in 0..p.col_span {
                        occupied[row + dr][col + dc] = true;
                    }
                }
                items.push(Item {
                    el: p.el,
                    path: p.path,
                    style: p.style,
                    col,
                    row,
                    col_span: p.col_span,
                    row_span: p.row_span,
                });
            }};
        }
        // Pass 1: definite both axes (overlap allowed, as in CSS).
        let mut rest: Vec<Pending> = Vec::new();
        for p in pending.drain(..) {
            match (p.col, p.row) {
                (Some(c), Some(r)) => place!(p, c, r),
                _ => rest.push(p),
            }
        }
        // Pass 2: locked to one axis.
        let mut auto: Vec<Pending> = Vec::new();
        for p in rest {
            match (p.col, p.row) {
                (Some(c), None) => {
                    let mut row = 0usize;
                    while !fits(&occupied, row, c, p.row_span, p.col_span) && row < 512 {
                        row += 1;
                    }
                    place!(p, c, row);
                }
                (None, Some(r)) => {
                    let mut col = 0usize;
                    while !fits(&occupied, r, col, p.row_span, p.col_span) && col < 512 {
                        col += 1;
                    }
                    place!(p, col, r);
                }
                _ => auto.push(p),
            }
        }
        // Pass 3: auto-placement.
        let row_limit = known_rows.max(1);
        let (mut cur_row, mut cur_col) = (0usize, 0usize);
        for p in auto {
            let cs = if style.grid_auto_flow_column {
                p.col_span
            } else {
                p.col_span.min(known_cols).max(1)
            };
            let p = Pending { col_span: cs, ..p };
            let (mut row, mut col) = if style.grid_auto_flow_dense {
                (0, 0)
            } else {
                (cur_row, cur_col)
            };
            loop {
                if style.grid_auto_flow_column {
                    if row + p.row_span > row_limit {
                        row = 0;
                        col += 1;
                    }
                    if fits(&occupied, row, col, p.row_span, p.col_span) {
                        break;
                    }
                    row += 1;
                    if col > 512 {
                        break;
                    }
                } else {
                    if col + p.col_span > known_cols {
                        col = 0;
                        row += 1;
                    }
                    if fits(&occupied, row, col, p.row_span, p.col_span) {
                        break;
                    }
                    col += 1;
                    if row > 512 {
                        break;
                    }
                }
            }
            cur_row = row;
            cur_col = col;
            place!(p, col, row);
        }
        if items.is_empty() {
            return 0.0;
        }
        let ncols = items
            .iter()
            .map(|i| i.col + i.col_span)
            .max()
            .unwrap_or(known_cols)
            .max(known_cols);
        let nrows = occupied.len().max(known_rows).max(1);
        let mut cols: Vec<TrackSize> = style.grid_cols.clone();
        while cols.len() < ncols {
            // Implicit columns (areas / explicit placement /
            // column flow) size as auto; a bare grid with no
            // template gets one flexible column.
            cols.push(if style.grid_cols.is_empty() && area_cols == 0 {
                TrackSize::Fr(1.0)
            } else {
                TrackSize::Auto
            });
        }
        // Resolve column widths.
        let gaps_w = style.gap_col * (ncols.saturating_sub(1)) as f32;
        let mut col_w = vec![0.0f32; ncols];
        let mut fr_total = 0.0f32;
        let mut fixed = 0.0f32;
        for (i, track) in cols.iter().enumerate() {
            match track {
                TrackSize::Px(px) => {
                    col_w[i] = *px;
                    fixed += px;
                }
                TrackSize::Pct(pct) => {
                    col_w[i] = w * pct / 100.0;
                    fixed += col_w[i];
                }
                TrackSize::Auto => {
                    let mut widest = 60.0f32;
                    for item in items.iter().filter(|it| it.col == i && it.col_span == 1) {
                        widest = widest.max(self.intrinsic_width(item.el, &item.path, style, w));
                    }
                    col_w[i] = widest.min(w);
                    fixed += col_w[i];
                }
                TrackSize::Fr(fr) => fr_total += fr,
            }
        }
        let remaining = (w - fixed - gaps_w).max(0.0);
        for (i, track) in cols.iter().enumerate() {
            if let TrackSize::Fr(fr) = track {
                col_w[i] = if fr_total > 0.0 {
                    remaining * fr / fr_total
                } else {
                    0.0
                };
            }
        }
        let total_w: f32 = col_w.iter().sum::<f32>() + gaps_w;
        let leftover = (w - total_w).max(0.0);
        let (start_x, extra_gap) = match style.justify {
            Justify::Center => (x + leftover / 2.0, 0.0),
            Justify::End => (x + leftover, 0.0),
            Justify::SpaceBetween if ncols > 1 => (x, leftover / (ncols - 1) as f32),
            Justify::SpaceAround => {
                let unit = leftover / ncols.max(1) as f32;
                (x + unit / 2.0, unit)
            }
            Justify::SpaceEvenly => {
                let unit = leftover / (ncols + 1) as f32;
                (x + unit, unit)
            }
            _ => (x, 0.0),
        };
        let col_x: Vec<f32> = {
            let mut xs = Vec::new();
            let mut cx = start_x;
            for cw in &col_w {
                xs.push(cx);
                cx += cw + style.gap_col + extra_gap;
            }
            xs
        };
        // Explicit row tracks; auto rows grow to content below.
        let mut row_h = vec![0.0f32; nrows];
        let mut row_explicit = vec![false; nrows];
        for (i, track) in style.grid_rows.iter().enumerate() {
            if i >= nrows {
                break;
            }
            match track {
                TrackSize::Px(px) => {
                    row_h[i] = *px;
                    row_explicit[i] = true;
                }
                TrackSize::Pct(pct) => {
                    if let Some(h) = style.height {
                        row_h[i] = h * pct / 100.0;
                        row_explicit[i] = true;
                    }
                }
                TrackSize::Fr(fr) => {
                    if let Some(h) = style.height {
                        let fr_sum: f32 = style
                            .grid_rows
                            .iter()
                            .map(|t| match t {
                                TrackSize::Fr(f) => *f,
                                _ => 0.0,
                            })
                            .sum();
                        if fr_sum > 0.0 {
                            row_h[i] = h * fr / fr_sum;
                            row_explicit[i] = true;
                        }
                    }
                }
                TrackSize::Auto => {}
            }
        }
        struct Placed {
            idx: usize,
            marks: (usize, usize, usize, usize),
            h: f32,
        }
        let mut placed: Vec<Placed> = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            let span = item.col_span.min(ncols - item.col).max(1);
            let cell_w: f32 = col_w[item.col..item.col + span].iter().sum::<f32>()
                + style.gap_col * (span - 1) as f32
                + extra_gap * (span - 1) as f32;
            // justify-items/self: shrink-to-fit + offset unless
            // stretch with no definite width.
            let justify = item.style.justify_self.unwrap_or(style.justify_items);
            let (iw, dx) = if justify == AlignItems::Stretch && item.style.width.is_none() {
                (cell_w, 0.0)
            } else {
                let iw = item
                    .style
                    .width
                    .unwrap_or_else(|| self.intrinsic_width(item.el, &item.path, style, cell_w))
                    .min(cell_w)
                    .max(1.0);
                let dx = match justify {
                    AlignItems::Center => (cell_w - iw) / 2.0,
                    AlignItems::End => cell_w - iw,
                    _ => 0.0,
                };
                (iw, dx)
            };
            let marks = self.marks();
            let h = self.layout_block(
                item.el,
                &item.path,
                style,
                col_x[item.col] + dx,
                y,
                iw,
                None,
            );
            if item.row_span <= 1 {
                row_h[item.row] = row_h[item.row].max(h);
            }
            placed.push(Placed { idx, marks, h });
        }
        // Multi-row spans: distribute deficit over spanned rows.
        for p in &placed {
            let item = &items[p.idx];
            let span = item.row_span.max(1);
            if span > 1 {
                let have: f32 = row_h[item.row..(item.row + span).min(nrows)]
                    .iter()
                    .sum::<f32>()
                    + style.gap_row * (span - 1) as f32;
                if p.h > have {
                    let deficit = (p.h - have) / span as f32;
                    for r in item.row..(item.row + span).min(nrows) {
                        row_h[r] += deficit;
                    }
                }
            }
        }
        // align-content: distribute leftover container height.
        let natural_h: f32 =
            row_h.iter().sum::<f32>() + style.gap_row * (nrows.saturating_sub(1)) as f32;
        let (start_dy, extra_gap_y) = match style.height {
            Some(container_h) if container_h > natural_h => {
                let leftover = container_h - natural_h;
                match style.align_content {
                    Justify::Center => (leftover / 2.0, 0.0),
                    Justify::End => (leftover, 0.0),
                    Justify::SpaceBetween if nrows > 1 => (0.0, leftover / (nrows - 1) as f32),
                    Justify::SpaceAround => {
                        let unit = leftover / nrows.max(1) as f32;
                        (unit / 2.0, unit)
                    }
                    Justify::SpaceEvenly => {
                        let unit = leftover / (nrows + 1) as f32;
                        (unit, unit)
                    }
                    Justify::Stretch => {
                        // Auto rows stretch; explicit tracks keep
                        // their size.
                        let auto_rows: Vec<usize> =
                            (0..nrows).filter(|i| !row_explicit[*i]).collect();
                        if !auto_rows.is_empty() {
                            let each = leftover / auto_rows.len() as f32;
                            for i in auto_rows {
                                row_h[i] += each;
                            }
                        }
                        (0.0, 0.0)
                    }
                    _ => (0.0, 0.0),
                }
            }
            _ => (0.0, 0.0),
        };
        let row_y: Vec<f32> = {
            let mut ys = Vec::new();
            let mut cy = y + start_dy;
            for rh in &row_h {
                ys.push(cy);
                cy += rh + style.gap_row + extra_gap_y;
            }
            ys
        };
        let placed_end = self.marks();
        for (pi, p) in placed.iter().enumerate() {
            let end = placed
                .get(pi + 1)
                .map(|next| next.marks)
                .unwrap_or(placed_end);
            let item = &items[p.idx];
            let span = item.row_span.max(1);
            let cell_h: f32 = row_h[item.row..(item.row + span).min(nrows)]
                .iter()
                .sum::<f32>()
                + (style.gap_row + extra_gap_y) * (span - 1) as f32;
            let align = item.style.align_self.unwrap_or(style.align_items);
            let dy = match align {
                AlignItems::Center => (cell_h - p.h) / 2.0,
                AlignItems::End => cell_h - p.h,
                _ => 0.0,
            };
            self.shift_slices(p.marks, end, 0.0, (row_y[item.row] - y) + dy.max(0.0));
            if item.style.position == Position::Relative {
                let (dx, rdy) = Self::relative_offset(&item.style, w);
                self.shift_slices(p.marks, end, dx, rdy);
            }
            if align == AlignItems::Stretch && p.h < cell_h && item.style.height.is_none() {
                self.stretch_slice(p.marks, end, p.h, cell_h);
            }
        }
        let total_h: f32 = row_h.iter().sum::<f32>()
            + (style.gap_row + extra_gap_y) * (nrows.saturating_sub(1)) as f32
            + start_dy;
        total_h
    }

    fn layout_table(
        &mut self,
        el: &Element,
        path: &[&Element],
        style: &ComputedStyle,
        x: f32,
        y: f32,
        w: f32,
    ) -> f32 {
        let mut rows: Vec<&Element> = Vec::new();
        collect_rows(el, &mut rows);
        if rows.is_empty() {
            return self.layout_children(el, path, style, x, y, w, style.height);
        }
        let cols = rows
            .iter()
            .map(|r| {
                r.children
                    .iter()
                    .filter(|c| matches!(c, Node::Element(e) if e.tag == "td" || e.tag == "th"))
                    .count()
            })
            .max()
            .unwrap_or(1)
            .max(1);
        let col_w = w / cols as f32;
        let mut cursor = y;
        for row in rows {
            let mut row_path: Vec<&Element> = path.to_vec();
            row_path.push(row);
            let mut cell_x = x;
            let mut row_h = 0.0f32;
            for child in &row.children {
                let Node::Element(cell) = child else { continue };
                if cell.tag != "td" && cell.tag != "th" {
                    continue;
                }
                let mut cell_path = row_path.clone();
                cell_path.push(cell);
                let h = self.layout_block(cell, &cell_path, style, cell_x, cursor, col_w, None);
                row_h = row_h.max(h);
                cell_x += col_w;
            }
            // Row separator.
            self.fill(
                x,
                cursor + row_h - 1.0,
                w,
                1.0,
                CssColor::rgb(0xdd, 0xdd, 0xdd),
            );
            cursor += row_h.max(4.0);
        }
        cursor - y
    }

    fn layout_pre(&mut self, el: &Element, style: &ComputedStyle, x: f32, y: f32, w: f32) -> f32 {
        let text = el.text_content();
        let line_h = style.font_size * style.line_height;
        let mut cursor = y;
        for line in text.trim_end_matches('\n').split('\n') {
            let mut shown = line.replace('\t', "    ");
            // Hard-clip very long lines instead of overflowing.
            while !shown.is_empty() && self.measure_str(&shown, style) > w {
                shown.pop();
            }
            if !shown.is_empty() {
                self.text(x, cursor + style.font_size, shown, style, None);
            }
            cursor += line_h;
        }
        cursor - y
    }

    fn control_key(&self, el: &Element) -> String {
        let idx = self
            .element_index
            .get(&(el as *const Element as usize))
            .copied()
            .unwrap_or(0);
        let name = el.attr("name").unwrap_or("");
        format!("{}#{}:{}", el.tag, idx, name)
    }

    /// Preferred image size: CSS > attributes > intrinsic,
    /// preserving aspect when only one dimension is specified.
    fn image_atomic(&self, el: &Element, style: &ComputedStyle) -> Atomic {
        let image = self.doc.image_for(el);
        let attr_dim = |name: &str| {
            el.attr(name)
                .and_then(|v| v.trim().trim_end_matches("px").parse::<f32>().ok())
                .filter(|v| *v > 0.0)
        };
        let intrinsic = image
            .as_ref()
            .map(|img| (img.width as f32, img.height as f32));
        let mut w = style
            .width
            .or_else(|| attr_dim("width"))
            .or_else(|| intrinsic.map(|(iw, _)| iw))
            .unwrap_or(240.0);
        let mut h = style
            .height
            .or_else(|| attr_dim("height"))
            .or_else(|| intrinsic.map(|(_, ih)| ih))
            .unwrap_or(135.0);
        if let Some((iw, ih)) = intrinsic {
            if iw > 0.0 && ih > 0.0 {
                let w_set = style.width.is_some() || attr_dim("width").is_some();
                let h_set = style.height.is_some() || attr_dim("height").is_some();
                if w_set && !h_set {
                    h = w * ih / iw;
                } else if h_set && !w_set {
                    w = h * iw / ih;
                }
            }
        }
        if let Some(max) = style.max_width {
            if w > max && w > 0.0 {
                h *= max / w;
                w = max;
            }
        }
        Atomic {
            w: w.clamp(1.0, 4000.0),
            h: h.clamp(1.0, 4000.0),
            radius: style.border_radius,
            kind: AtomicKind::Image {
                alt: collapse_ws(el.attr("alt").unwrap_or("")),
                image,
            },
        }
    }

    /// Build a form-control atomic, or None for hidden inputs.
    fn control_atomic(&self, el: &Element, style: &ComputedStyle) -> Option<Atomic> {
        let key = self.control_key(el);
        let name = el.attr("name").unwrap_or("").to_string();
        let disabled = self
            .disabled_controls
            .contains(&(el as *const Element as usize))
            || el.attr("disabled").is_some();
        let input_type = el
            .attr("type")
            .unwrap_or(if el.tag == "button" { "submit" } else { "text" })
            .to_ascii_lowercase();
        if el.tag == "input" && input_type == "hidden" {
            return None;
        }
        let state_value = self.form_state.values.get(&key).cloned();
        let (kind, label, value, w, h) = match el.tag.as_str() {
            "textarea" => {
                let rows = el
                    .attr("rows")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(4)
                    .clamp(1, 20);
                let cols = el
                    .attr("cols")
                    .and_then(|v| v.parse::<f32>().ok())
                    .unwrap_or(40.0);
                let value = state_value.unwrap_or_else(|| {
                    let raw = el.text_content();
                    raw.strip_prefix("\r\n")
                        .or_else(|| raw.strip_prefix('\n'))
                        .unwrap_or(&raw)
                        .to_string()
                });
                (
                    ControlKind::TextArea {
                        placeholder: el.attr("placeholder").unwrap_or("").to_string(),
                        rows,
                    },
                    String::new(),
                    value,
                    style
                        .width
                        .unwrap_or((cols * 8.0 + 16.0).clamp(120.0, 640.0)),
                    style.height.unwrap_or(rows as f32 * 20.0 + 12.0),
                )
            }
            "select" => {
                let multiple = el.attr("multiple").is_some();
                let mut options: Vec<SelectOptionHit> = Vec::new();
                fn walk(el: &Element, group_disabled: bool, options: &mut Vec<SelectOptionHit>) {
                    for child in &el.children {
                        if let Node::Element(e) = child {
                            match e.tag.as_str() {
                                "option" => {
                                    let label = collapse_ws(&e.text_content());
                                    options.push(SelectOptionHit {
                                        value: e
                                            .attr("value")
                                            .map(|v| v.to_string())
                                            .unwrap_or_else(|| label.clone()),
                                        label,
                                        disabled: group_disabled || e.attr("disabled").is_some(),
                                        selected: e.attr("selected").is_some(),
                                    });
                                }
                                "optgroup" => {
                                    walk(e, group_disabled || e.attr("disabled").is_some(), options)
                                }
                                _ => {}
                            }
                        }
                    }
                }
                walk(el, el.attr("disabled").is_some(), &mut options);
                if options.is_empty() {
                    options.push(SelectOptionHit {
                        value: String::new(),
                        label: String::new(),
                        disabled: false,
                        selected: true,
                    });
                }
                if let Some(v) = &state_value {
                    // Shell state: single value, or newline-joined
                    // values for multiple selects.
                    let chosen: Vec<&str> = v.split('\n').collect();
                    for o in options.iter_mut() {
                        o.selected = chosen.contains(&o.value.as_str());
                    }
                } else if !multiple {
                    if let Some(last) = options.iter().rposition(|o| o.selected) {
                        for (i, o) in options.iter_mut().enumerate() {
                            o.selected = i == last;
                        }
                    } else if let Some(first) = options.iter_mut().find(|o| !o.disabled) {
                        first.selected = true;
                    }
                }
                let selected = options.iter().position(|o| o.selected).unwrap_or(0);
                let value = options
                    .iter()
                    .filter(|o| o.selected)
                    .map(|o| o.value.clone())
                    .collect::<Vec<_>>()
                    .join("\n");
                let label = options
                    .iter()
                    .filter(|o| o.selected)
                    .map(|o| o.label.clone())
                    .collect::<Vec<_>>()
                    .join(", ");
                let longest = options
                    .iter()
                    .map(|o| self.measure_plain(&o.label, style.font_size, false))
                    .fold(0.0f32, f32::max);
                (
                    ControlKind::Select {
                        options,
                        selected,
                        multiple,
                    },
                    label,
                    value,
                    style.width.unwrap_or((longest + 44.0).clamp(120.0, 420.0)),
                    style.height.unwrap_or(34.0),
                )
            }
            "button" => {
                let label = {
                    let t = collapse_ws(&el.text_content());
                    if t.is_empty() {
                        el.attr("value").unwrap_or("Button").to_string()
                    } else {
                        t
                    }
                };
                let text_w = self.measure_plain(&label, style.font_size, true);
                (
                    ControlKind::Button {
                        submit: input_type == "submit",
                        reset: input_type == "reset",
                        image: false,
                    },
                    label.clone(),
                    el.attr("value").unwrap_or("").to_string(),
                    style.width.unwrap_or((text_w + 32.0).clamp(64.0, 420.0)),
                    style.height.unwrap_or(36.0),
                )
            }
            "progress" => {
                let max = el
                    .attr("max")
                    .and_then(|v| v.parse::<f32>().ok())
                    .unwrap_or(1.0)
                    .max(0.01);
                let value = el.attr("value").unwrap_or("0").to_string();
                (
                    ControlKind::Progress { max },
                    String::new(),
                    value,
                    style.width.unwrap_or(180.0),
                    style.height.unwrap_or(16.0),
                )
            }
            "meter" => {
                let min = el
                    .attr("min")
                    .and_then(|v| v.parse::<f32>().ok())
                    .unwrap_or(0.0);
                let max = el
                    .attr("max")
                    .and_then(|v| v.parse::<f32>().ok())
                    .unwrap_or(1.0)
                    .max(min + 0.01);
                (
                    ControlKind::Meter { min, max },
                    String::new(),
                    el.attr("value").unwrap_or("0").to_string(),
                    style.width.unwrap_or(180.0),
                    style.height.unwrap_or(16.0),
                )
            }
            _ => {
                // <input>
                match input_type.as_str() {
                    "checkbox" => (
                        ControlKind::Checkbox,
                        String::new(),
                        el.attr("value").unwrap_or("on").to_string(),
                        20.0,
                        20.0,
                    ),
                    "radio" => (
                        ControlKind::Radio,
                        String::new(),
                        el.attr("value").unwrap_or("on").to_string(),
                        20.0,
                        20.0,
                    ),
                    "range" => {
                        let min = el
                            .attr("min")
                            .and_then(|v| v.parse::<f32>().ok())
                            .unwrap_or(0.0);
                        let max = el
                            .attr("max")
                            .and_then(|v| v.parse::<f32>().ok())
                            .unwrap_or(100.0)
                            .max(min + 0.01);
                        let step = el
                            .attr("step")
                            .and_then(|v| v.parse::<f32>().ok())
                            .unwrap_or(1.0)
                            .max(0.001);
                        let value = state_value.unwrap_or_else(|| {
                            el.attr("value")
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| format!("{}", (min + max) / 2.0))
                        });
                        (
                            ControlKind::Range { min, max, step },
                            String::new(),
                            value,
                            style.width.unwrap_or(180.0),
                            style.height.unwrap_or(28.0),
                        )
                    }
                    "submit" | "reset" | "button" | "image" => {
                        let label = el
                            .attr("value")
                            .map(|v| v.to_string())
                            .filter(|v| !v.trim().is_empty())
                            .unwrap_or_else(|| match input_type.as_str() {
                                "submit" => "Submit".into(),
                                "reset" => "Reset".into(),
                                "image" => el.attr("alt").unwrap_or("Submit").into(),
                                _ => "Button".into(),
                            });
                        let text_w = self.measure_plain(&label, style.font_size, true);
                        (
                            ControlKind::Button {
                                submit: input_type == "submit" || input_type == "image",
                                reset: input_type == "reset",
                                image: input_type == "image",
                            },
                            label.clone(),
                            el.attr("value").unwrap_or("").to_string(),
                            style.width.unwrap_or((text_w + 32.0).clamp(64.0, 420.0)),
                            style.height.unwrap_or(36.0),
                        )
                    }
                    "file" => (
                        ControlKind::File {
                            accept: el.attr("accept").unwrap_or("").to_string(),
                            multiple: el.attr("multiple").is_some(),
                        },
                        "Choose file".into(),
                        state_value.unwrap_or_default(),
                        style.width.unwrap_or(280.0),
                        style.height.unwrap_or(36.0),
                    ),
                    "color" => (
                        ControlKind::Color,
                        String::new(),
                        state_value
                            .unwrap_or_else(|| el.attr("value").unwrap_or("#000000").to_string()),
                        style.width.unwrap_or(64.0),
                        style.height.unwrap_or(34.0),
                    ),
                    _ => {
                        let size = el
                            .attr("size")
                            .and_then(|v| v.parse::<f32>().ok())
                            .unwrap_or(20.0);
                        let value = state_value
                            .unwrap_or_else(|| el.attr("value").unwrap_or("").to_string());
                        (
                            ControlKind::Text {
                                password: input_type == "password",
                                placeholder: el.attr("placeholder").unwrap_or("").to_string(),
                            },
                            String::new(),
                            value,
                            style
                                .width
                                .unwrap_or((size * 8.5 + 20.0).clamp(80.0, 560.0)),
                            style.height.unwrap_or(34.0),
                        )
                    }
                }
            }
        };
        let checked = self
            .form_state
            .checked
            .get(&key)
            .copied()
            .unwrap_or_else(|| el.attr("checked").is_some());
        let focused = self.form_state.focused.as_deref() == Some(key.as_str());
        Some(Atomic {
            w: w.clamp(12.0, 2000.0),
            h: h.clamp(12.0, 2000.0),
            radius: style.border_radius,
            kind: AtomicKind::Control {
                hit: ControlHit {
                    x: 0.0,
                    y: 0.0,
                    w: 0.0,
                    h: 0.0,
                    key,
                    name,
                    kind,
                    value,
                    checked,
                    disabled,
                    readonly: el.attr("readonly").is_some(),
                    maxlength: el
                        .attr("maxlength")
                        .and_then(|v| v.trim().parse::<usize>().ok()),
                    form: self
                        .form_owners
                        .get(&(el as *const Element as usize))
                        .cloned()
                        .or_else(|| self.form_stack.last().cloned()),
                    path: self
                        .element_paths
                        .get(&(el as *const Element as usize))
                        .cloned()
                        .unwrap_or_default(),
                    z: 0,
                },
                label,
                focused,
            },
        })
    }

    fn is_control_tag(tag: &str) -> bool {
        matches!(
            tag,
            "input" | "button" | "select" | "textarea" | "progress" | "meter"
        )
    }

    /// Re-resolve a block-level atomic's radius clip: the
    /// curve belongs to the border box, so the content-box
    /// shape is the outer radii shrunk by border+padding on
    /// each axis (emit_atomic resolved against the atomic
    /// size alone, right for inline replaced boxes whose
    /// border box is the atomic box).
    fn fix_atomic_radius(
        &mut self,
        item: usize,
        style: &ComputedStyle,
        box_x: f32,
        box_y: f32,
        box_w: f32,
        content_h: f32,
    ) {
        if style.border_radius.is_zero() {
            return;
        }
        let box_h = content_h + style.padding[0] + style.padding[2] + style.border_width * 2.0;
        let radii = style
            .border_radius
            .resolve(box_w, box_h)
            .inset_xy(
                style.border_width + style.padding[3].max(style.padding[1]),
                style.border_width + style.padding[0].max(style.padding[2]),
            )
            .scaled(self.zoom);
        let content = ClipRect::new(
            (box_x + style.border_width + style.padding[3]) * self.zoom,
            (box_y + style.border_width + style.padding[0]) * self.zoom,
            (box_w - style.border_width * 2.0 - style.padding[1] - style.padding[3]).max(0.0)
                * self.zoom,
            content_h * self.zoom,
        );
        if let Some(item) = self.items.get_mut(item) {
            *item.clip_mut() = Some(content.with_shape(RoundedClip {
                x: content.x,
                y: content.y,
                w: content.w,
                h: content.h,
                radii,
                clip_x: true,
                clip_y: true,
            }));
        }
    }

    /// Emit an atomic at (x, y) sized w x h (unzoomed coords);
    /// registers the control hit box when applicable.
    fn emit_atomic(&mut self, atomic: &Atomic, x: f32, y: f32, w: f32, h: f32) {
        // Replaced/control content clips to its own
        // border-radius curve. Ancestor overflow clips
        // intersect with this shape later; block-level
        // atomics have the shape re-resolved against the
        // border box by the caller.
        let clip = if atomic.radius.is_zero() {
            None
        } else {
            let rect = ClipRect::new(x * self.zoom, y * self.zoom, w * self.zoom, h * self.zoom);
            Some(rect.with_shape(RoundedClip {
                x: rect.x,
                y: rect.y,
                w: rect.w,
                h: rect.h,
                radii: atomic.radius.resolve(w, h).scaled(self.zoom),
                clip_x: true,
                clip_y: true,
            }))
        };
        match &atomic.kind {
            AtomicKind::Image { alt, image } => {
                self.items.push(Paint::Image {
                    x: x * self.zoom,
                    y: y * self.zoom,
                    w: w * self.zoom,
                    h: h * self.zoom,
                    alt: alt.clone(),
                    image: image.clone(),
                    z: self.z_key(1),
                    clip,
                });
            }
            AtomicKind::Control {
                hit,
                label,
                focused,
            } => {
                self.items.push(Paint::Control {
                    x: x * self.zoom,
                    y: y * self.zoom,
                    w: w * self.zoom,
                    h: h * self.zoom,
                    kind: hit.kind.clone(),
                    label: label.clone(),
                    value: hit.value.clone(),
                    checked: hit.checked,
                    disabled: hit.disabled,
                    focused: *focused,
                    z: self.z_key(1),
                    clip,
                });
                let mut hit = hit.clone();
                hit.z = self.z_key(1);
                hit.x = x * self.zoom;
                hit.y = y * self.zoom;
                hit.w = w * self.zoom;
                hit.h = h * self.zoom;
                self.controls.push(hit);
            }
        }
    }

    fn collect_inline_text(
        &self,
        text: &str,
        style: &ComputedStyle,
        link: Option<&LinkInfo>,
        out: &mut Vec<InlineWord>,
    ) {
        for word in text.split_whitespace() {
            out.push(InlineWord {
                text: style.text_transform.apply(word),
                style: style.clone(),
                link: link.cloned(),
                atomic: None,
                inline_block: None,
            });
        }
    }

    fn collect_inline_element(
        &mut self,
        el: &Element,
        path: &[&Element],
        parent: &ComputedStyle,
        link: Option<&LinkInfo>,
        static_pos: (f32, f32),
        out: &mut Vec<InlineWord>,
    ) {
        let style = self.style_for(path, parent);
        if style.display == Display::None {
            return;
        }
        // Abspos/fixed inside inline content (the badge-in-a-
        // card pattern): out of flow, deferred to its
        // containing block; surrounding text keeps flowing.
        if matches!(style.position, Position::Absolute | Position::Fixed) {
            self.defer(el, path, parent, &style, static_pos.0, static_pos.1, 0.0);
            return;
        }
        // Atomic inline-level block container: width/height
        // and overflow apply, so lay the box out now (at the
        // origin; `layout_inline` shifts the emitted slice
        // into its line position, clips and nested scroll
        // boxes included). Replaced/control tags keep their
        // atomic paths below -- their box is the widget/image
        // rect itself, so overflow has nothing to clip.
        // A plain non-replaced inline box is the opposite:
        // CSS Overflow applies to block containers and
        // inline-blocks, not to `display: inline`, where
        // width/height/overflow are inapplicable and the
        // content simply flows and wraps with the line (the
        // `_` arm below). No clip is invented for it.
        if style.display == Display::InlineBlock
            && el.tag != "img"
            && el.tag != "picture"
            && !Self::is_control_tag(&el.tag)
        {
            let padding_lr = style.padding[1] + style.padding[3];
            let border_lr = style.border_width * 2.0;
            let margin_lr = style.margin[1] + style.margin[3];
            let (avail_w, forced_w) = if let (Some(w), None) = (style.width, style.width_pct) {
                (w + padding_lr + border_lr + margin_lr, None)
            } else if let Some(content) = style.used_width(self.viewport_w) {
                // Percentage against the containing block;
                // collection does not know it yet, so the
                // viewport stands in (labeled approximation,
                // exact for top-level inline-blocks). A mixed
                // calc() sum resolves its px part exactly and
                // its percentage part against the viewport.
                let content = content.max(20.0);
                (content + padding_lr + border_lr + margin_lr, Some(content))
            } else {
                // Shrink-to-fit, estimated like flex/grid items.
                let est = (self.intrinsic_width(el, path, parent, self.viewport_w) - padding_lr)
                    .clamp(20.0, self.viewport_w.max(20.0));
                (self.viewport_w, Some(est))
            };
            let marks = self.marks();
            let anchors_start = self.anchors.len();
            let h =
                self.layout_block_forced(el, path, parent, 0.0, 0.0, avail_w, None, None, forced_w);
            let w = self.last_block_box.0 + margin_lr;
            if style.position == Position::Relative {
                let (dx, dy) = Self::relative_offset(&style, self.viewport_w);
                let end = self.marks();
                self.shift_slices(marks, end, dx, dy);
            }
            out.push(InlineWord {
                text: String::new(),
                style,
                link: link.cloned(),
                atomic: None,
                inline_block: Some(InlineBlockBox {
                    w,
                    h,
                    marks,
                    end: self.marks(),
                    anchors: (anchors_start, self.anchors.len()),
                }),
            });
            return;
        }
        match el.tag.as_str() {
            "br" => out.push(InlineWord {
                text: "\n".into(),
                style,
                link: None,
                atomic: None,
                inline_block: None,
            }),
            "img" => {
                let atomic = self.image_atomic(el, &style);
                let label = match &atomic.kind {
                    AtomicKind::Image { alt, .. } if !alt.is_empty() => {
                        format!("[Image: {alt}]")
                    }
                    _ => "[Image]".to_string(),
                };
                out.push(InlineWord {
                    text: label,
                    style,
                    link: link.cloned(),
                    atomic: Some(atomic),
                    inline_block: None,
                });
            }
            "picture" => {
                // Render the nested <img> (source srcset was
                // already considered by load_images).
                for child in &el.children {
                    if let Node::Element(child_el) = child {
                        if child_el.tag == "img" {
                            let mut child_path: Vec<&Element> = path.to_vec();
                            child_path.push(child_el);
                            self.collect_inline_element(
                                child_el,
                                &child_path,
                                &style,
                                link,
                                static_pos,
                                out,
                            );
                        }
                    }
                }
            }
            "input" | "button" | "select" | "textarea" | "progress" | "meter" => {
                if let Some(atomic) = self.control_atomic(el, &style) {
                    let label = format!("[{}]", el.tag);
                    out.push(InlineWord {
                        text: label,
                        style,
                        link: None,
                        atomic: Some(atomic),
                        inline_block: None,
                    });
                }
            }
            _ => {
                let own_link;
                let link = if el.tag == "a" {
                    match el
                        .attr("href")
                        .and_then(|h| resolve_url(&self.doc.base_url, h))
                    {
                        Some(url) => {
                            own_link = LinkInfo {
                                url,
                                download: el.attr("download").map(|v| v.to_string()),
                                referrer_policy: element_referrer_policy(el),
                                path: self
                                    .element_paths
                                    .get(&(el as *const Element as usize))
                                    .cloned()
                                    .unwrap_or_default(),
                            };
                            Some(&own_link)
                        }
                        None => link,
                    }
                } else {
                    link
                };
                if let Some((text, pseudo_style)) =
                    pseudo_content(self.doc, path, &style, &PseudoClass::Before)
                {
                    self.collect_inline_text(&text, &pseudo_style, link, out);
                }
                for child in &el.children {
                    match child {
                        Node::Text(text) => self.collect_inline_text(text, &style, link, out),
                        Node::Element(child_el) => {
                            let mut child_path: Vec<&Element> = path.to_vec();
                            child_path.push(child_el);
                            // Block children inside inline context
                            // flatten to their text (approximation).
                            self.collect_inline_element(
                                child_el,
                                &child_path,
                                &style,
                                link,
                                static_pos,
                                out,
                            );
                        }
                    }
                }
                if let Some((text, pseudo_style)) =
                    pseudo_content(self.doc, path, &style, &PseudoClass::After)
                {
                    self.collect_inline_text(&text, &pseudo_style, link, out);
                }
            }
        }
    }

    /// Word-wrap inline words; returns height consumed. Line
    /// boxes shorten around placed floats: each line's
    /// available width and left edge come from the float
    /// intrusions at that line's y, and a line that would be
    /// squeezed under 48px drops below the float instead.
    fn layout_inline(
        &mut self,
        words: &[InlineWord],
        block_style: &ComputedStyle,
        x: f32,
        y: f32,
        w: f32,
    ) -> f32 {
        struct Placed {
            idx: usize,
            dx: f32,
            width: f32,
        }
        if words.is_empty() {
            return block_style.font_size * block_style.line_height * 0.6;
        }
        let empty_h = block_style.font_size * block_style.line_height * 0.6;
        let mut cursor = y;
        let mut i = 0usize;
        while i < words.len() {
            if words[i].text == "\n" {
                cursor += empty_h;
                i += 1;
                continue;
            }
            let probe_h = block_style.font_size * block_style.line_height.max(1.15);
            let (mut li, mut ri) = self.float_intrusions(x, cursor, w, probe_h);
            while w - li - ri < 48.0 {
                match self.next_float_bottom(x, cursor, w) {
                    Some(next) if next > cursor => {
                        cursor = next;
                        let intrusions = self.float_intrusions(x, cursor, w, probe_h);
                        li = intrusions.0;
                        ri = intrusions.1;
                    }
                    _ => break,
                }
            }
            let avail = (w - li - ri).max(24.0);
            let mut line: Vec<Placed> = Vec::new();
            let mut line_w = 0.0f32;
            while i < words.len() && words[i].text != "\n" {
                let word = &words[i];
                let width = if let Some(block) = &word.inline_block {
                    // Atomic: the box keeps its width even when
                    // wider than the line (it then sits alone
                    // and overflows the line box visibly, as a
                    // long word does; its own overflow clip
                    // still bounds its descendants).
                    block.w
                } else {
                    match &word.atomic {
                        Some(atomic) => atomic.w.min(avail.max(24.0)),
                        None => self.measure_str(&word.text, &word.style),
                    }
                };
                let gap = if line.is_empty() {
                    0.0
                } else {
                    self.measure_str(" ", &word.style)
                };
                if !line.is_empty() && line_w + gap + width > avail {
                    break;
                }
                let dx = if line.is_empty() { 0.0 } else { line_w + gap };
                line_w = dx + width;
                line.push(Placed { idx: i, dx, width });
                i += 1;
            }
            if i < words.len() && words[i].text == "\n" {
                i += 1;
            }
            if line.is_empty() {
                cursor += empty_h;
                continue;
            }
            let max_size = line
                .iter()
                .map(|p| words[p.idx].style.font_size)
                .fold(0.0f32, f32::max);
            let text_line_h = max_size * block_style.line_height.max(1.15);
            let atomic_h = line
                .iter()
                .filter_map(|p| {
                    words[p.idx].atomic.as_ref().map(|a| {
                        if a.w > 0.0 && p.width < a.w {
                            a.h * p.width / a.w
                        } else {
                            a.h
                        }
                    })
                })
                .fold(0.0f32, f32::max);
            let block_h = line
                .iter()
                .filter_map(|p| words[p.idx].inline_block.as_ref().map(|b| b.h))
                .fold(0.0f32, f32::max);
            let line_h = text_line_h
                .max(if atomic_h > 0.0 { atomic_h + 4.0 } else { 0.0 })
                .max(block_h);
            let total_w = line.last().map(|p| p.dx + p.width).unwrap_or(0.0);
            let align_dx = match block_style.align {
                Align::Left => 0.0,
                Align::Center => ((avail - total_w) / 2.0).max(0.0),
                Align::Right => (avail - total_w).max(0.0),
            };
            for placed in &line {
                let word = &words[placed.idx];
                let wx = x + li + align_dx + placed.dx;
                let baseline = cursor + max_size;
                if let Some(block) = &word.inline_block {
                    // Bottom-aligned in the line box. For a
                    // non-visible overflow that is also the
                    // spec baseline (bottom margin edge); for
                    // visible overflow the true last-line
                    // baseline is approximated by the bottom
                    // edge (labeled limit). The pre-laid slice
                    // -- paint, hit boxes, nested scroll boxes
                    // and their clips -- shifts as one.
                    let ay = cursor + (line_h - block.h).max(0.0);
                    self.shift_slices(block.marks, block.end, wx, ay);
                    for (_, anchor_y) in &mut self.anchors[block.anchors.0..block.anchors.1] {
                        *anchor_y += ay;
                    }
                } else if let Some(atomic) = &word.atomic {
                    let ah = if atomic.w > 0.0 && placed.width < atomic.w {
                        atomic.h * placed.width / atomic.w
                    } else {
                        atomic.h
                    };
                    let ay = cursor + ((line_h - ah) / 2.0).max(0.0);
                    self.emit_atomic(atomic, wx, ay, placed.width, ah);
                } else {
                    self.text(
                        wx,
                        baseline,
                        word.text.clone(),
                        &word.style,
                        word.link.as_ref().map(|l| l.url.clone()),
                    );
                }
                if let Some(link) = &word.link {
                    self.links.push(LinkHit {
                        x: wx * self.zoom,
                        y: cursor * self.zoom,
                        w: placed.width * self.zoom,
                        h: line_h * self.zoom,
                        url: link.url.clone(),
                        download: link.download.clone(),
                        referrer_policy: link.referrer_policy,
                        path: link.path.clone(),
                        z: self.z_key(2),
                    });
                }
            }
            cursor += line_h;
        }
        cursor - y
    }

    fn fill(&mut self, x: f32, y: f32, w: f32, h: f32, color: CssColor) {
        if w <= 0.0 || h <= 0.0 || color.a == 0 {
            return;
        }
        self.items.push(Paint::Fill {
            x: x * self.zoom,
            y: y * self.zoom,
            w: w * self.zoom,
            h: h * self.zoom,
            color,
            radii: CornerRadii::ZERO,
            z: self.z_key(0),
            clip: None,
        });
    }

    fn text(
        &mut self,
        x: f32,
        baseline: f32,
        text: String,
        style: &ComputedStyle,
        link: Option<String>,
    ) {
        let webfont = text.chars().find(|c| !c.is_whitespace()).and_then(|ch| {
            self.doc
                .loaded_face_for(&style.font_family, style.bold, style.italic, ch)
        });
        self.items.push(Paint::Text {
            x: x * self.zoom,
            y: baseline * self.zoom,
            text,
            size: style.font_size * self.zoom,
            color: CssColor {
                a: (style.color.a as f32 * style.opacity.clamp(0.0, 1.0)) as u8,
                ..style.color
            },
            bold: style.bold,
            italic: style.italic,
            underline: style.underline,
            monospace: style.monospace,
            font_family: style.font_family.clone(),
            webfont,
            link,
            z: self.z_key(2),
            clip: None,
        });
    }
}

fn collect_rows<'a>(el: &'a Element, out: &mut Vec<&'a Element>) {
    for child in &el.children {
        if let Node::Element(e) = child {
            if e.tag == "tr" {
                out.push(e);
            } else if matches!(e.tag.as_str(), "thead" | "tbody" | "tfoot") {
                collect_rows(e, out);
            }
        }
    }
}

// ------------------------------------------------------------------ URLs

/// Schemes a page link must never navigate to.
pub fn is_blocked_link(url: &str) -> bool {
    let lower = crate::url::preprocess_url_input(url).to_ascii_lowercase();
    lower.starts_with("javascript:") || lower.starts_with("vbscript:") || lower.starts_with("data:")
}

/// Address space of a URL host, for SSRF / Private Network
/// Access style guards. `Public` is least private.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressSpace {
    Loopback = 0,
    Private = 1,
    Public = 2,
}

fn ipv4_space(ip: std::net::Ipv4Addr) -> AddressSpace {
    let o = ip.octets();
    if o[0] == 127 || ip.is_unspecified() {
        return AddressSpace::Loopback;
    }
    if ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || o[0] == 0 // 0.0.0.0/8 "this host"
        || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
        || o[0] >= 240
    // reserved
    {
        return AddressSpace::Private;
    }
    AddressSpace::Public
}

fn ip_space(ip: std::net::IpAddr) -> AddressSpace {
    match ip {
        std::net::IpAddr::V4(v4) => ipv4_space(v4),
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return AddressSpace::Loopback;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ipv4_space(v4);
            }
            let seg = v6.segments();
            if (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (seg[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
                || (seg[0] & 0xff00) == 0xff00 // multicast
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
            // documentation
            {
                return AddressSpace::Private;
            }
            AddressSpace::Public
        }
    }
}

/// Parse inet_aton-style IPv4 spellings browsers/resolvers
/// accept (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`)
/// so a guard cannot be bypassed by respelling loopback.
fn parse_aton_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let parse_part = |part: &str| -> Option<u32> {
        if part.is_empty() {
            return None;
        }
        let (digits, radix) =
            if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                (hex, 16)
            } else if part.len() > 1 && part.starts_with('0') {
                (part, 8)
            } else {
                (part, 10)
            };
        if digits.is_empty() {
            return None;
        }
        u32::from_str_radix(digits, radix).ok()
    };
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    // Only numeric-looking hosts take this path.
    if !parts.iter().all(|p| {
        p.bytes().all(|b| b.is_ascii_alphanumeric())
            && p.bytes().next().is_some_and(|b| b.is_ascii_digit())
    }) {
        return None;
    }
    let values: Vec<u32> = parts.iter().map(|p| parse_part(p)).collect::<Option<_>>()?;
    let last_bits = 8 * (4 - values.len() as u32 + 1);
    if values[..values.len() - 1].iter().any(|v| *v > 255)
        || *values.last().unwrap() >= (1u64 << last_bits) as u32 && last_bits < 32
    {
        return None;
    }
    let mut addr: u32 = 0;
    for (i, v) in values.iter().enumerate() {
        if i + 1 == values.len() {
            addr |= v;
        } else {
            addr |= v << (24 - 8 * i as u32);
        }
    }
    Some(std::net::Ipv4Addr::from(addr))
}

/// Classify a URL host without DNS. Hostnames that are not
/// IP literals are `Public` unless they are loopback names
/// (`localhost`, `*.localhost`) or mDNS (`.local`); DNS
/// rebinding for agent downloads is checked separately at
/// connect time in `fetch_download` hops.
pub fn host_address_space(host: &str) -> AddressSpace {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&host);
    let host = host.split('%').next().unwrap_or(host); // IPv6 zone
    if host.is_empty() || host == "localhost" || host.ends_with(".localhost") {
        return AddressSpace::Loopback;
    }
    if host.ends_with(".local") {
        return AddressSpace::Private;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip_space(ip);
    }
    if let Some(v4) = parse_aton_ipv4(host) {
        return ipv4_space(v4);
    }
    AddressSpace::Public
}

/// Validate an agent-download URL: http/https on a public
/// host only. `file:`/`data:`/loopback/private/link-local
/// (incl. cloud metadata 169.254.169.254) are refused so a
/// confirmed-but-prompt-injected agent call cannot copy a
/// local file or reach an internal service into Downloads.
/// Returns the normalized URL on success.
pub fn validate_download_url(url: &str) -> Result<String, String> {
    let parsed = parse_absolute(url.trim())
        .ok_or_else(|| format!("download refused: not a valid URL: {url}"))?;
    if !matches!(parsed.scheme.as_str(), "http" | "https") {
        return Err(format!(
            "download refused: {} URLs are not downloadable by an agent (http/https only)",
            parsed.scheme
        ));
    }
    if host_address_space(&parsed.host) != AddressSpace::Public {
        return Err(format!(
            "download refused: {} is not a public host (loopback/private/link-local downloads are refused for agents)",
            parsed.host
        ));
    }
    Ok(parsed.display())
}

/// Redirect guard shared by every fetch kind: only http/https
/// targets, never an https->http downgrade (which would
/// defeat HTTPS-only and leak cookies/headers in cleartext),
/// and never to a more-private address space than the current
/// hop (public -> private/loopback and private -> loopback
/// are the SSRF shape; localhost -> localhost dev redirects
/// keep working).
pub fn redirect_refusal(current_url: &str, next_url: &str) -> Option<String> {
    let current = parse_absolute(current_url)?;
    let next = match parse_absolute(next_url) {
        Some(next) => next,
        None => return Some("redirect to a non-http(s) URL was refused".into()),
    };
    if !matches!(next.scheme.as_str(), "http" | "https") {
        return Some(format!("redirect to a {} URL was refused", next.scheme));
    }
    if current.scheme == "https" && next.scheme == "http" {
        return Some(
            "redirect from https to http was refused (downgrade would defeat HTTPS-only)".into(),
        );
    }
    if host_address_space(&next.host) < host_address_space(&current.host) {
        return Some(format!(
            "redirect to non-public host {} was refused",
            next.host
        ));
    }
    None
}

fn same_origin(a: &crate::url::ParsedUrl, b: &crate::url::ParsedUrl) -> bool {
    a.scheme == b.scheme && a.host == b.host && a.port == b.port
}

/// Is this a status the redirect machinery follows (with a
/// `Location`)? 300/304/305/306 are deliberately not followed.
pub fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// The request for the next redirect hop (fetch spec,
/// HTTP-redirect fetch):
/// * 303 turns any method except HEAD into GET and drops the
///   body; 301/302 do the same only for POST. PUT/PATCH/DELETE
///   keep method and body on 301/302, and 307/308 always do.
///   (The old code turned every non-GET/HEAD method into GET on
///   301/302, silently rewriting API writes into reads.)
/// * When the body is dropped, entity headers describing it
///   (`Content-Encoding`/`-Language`/`-Location`/`-MD5` and the
///   forbidden-at-send `Content-Type`/`Content-Length`) go too.
/// * Cross-origin hops strip `Authorization` and
///   `Proxy-Authorization` (credentials never cross origins),
///   plus `Range`/`If-Range` (a resume validator belongs to the
///   origin that issued it; dropping it makes the target answer
///   200 and the download verdict restart instead of splicing).
///   Other custom headers survive, as in browsers. Cookies are
///   not carried either: the jar recomputes the `Cookie` header
///   for the new target on the next hop.
fn redirect_next_request(status: u16, request: &HttpRequest, cross_origin: bool) -> HttpRequest {
    let rewrite_to_get = (status == 303 && !request.method.eq_ignore_ascii_case("HEAD"))
        || (matches!(status, 301 | 302) && request.method.eq_ignore_ascii_case("POST"));
    let mut next = if rewrite_to_get {
        let mut get = HttpRequest::get();
        get.headers = request.headers.clone();
        get.redirect = request.redirect;
        get.origin = request.origin.clone();
        get.credentials = request.credentials;
        get.referrer_url = request.referrer_url.clone();
        get.referrer_policy = request.referrer_policy;
        get.cache = request.cache;
        get
    } else {
        request.clone()
    };
    if rewrite_to_get {
        next.headers.retain(|(name, _)| {
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "content-encoding"
                    | "content-language"
                    | "content-location"
                    | "content-md5"
                    | "content-type"
                    | "content-length"
            )
        });
    }
    if cross_origin {
        next.headers.retain(|(name, _)| {
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "authorization" | "proxy-authorization" | "range" | "if-range"
            )
        });
    }
    next
}

/// A redirect `Location` without a fragment inherits the
/// current URL's fragment (RFC 9110 10.2.2 / fetch spec), so
/// `page#section` -> 302 `/other` lands on `/other#section`.
fn inherit_fragment(current_url: &str, next_url: &str) -> String {
    let current = parse_absolute(current_url);
    let next = parse_absolute(next_url);
    match (current, next) {
        (Some(current), Some(next)) if next.fragment.is_none() => match current.fragment {
            Some(fragment) => format!("{next_url}#{fragment}"),
            None => next_url.to_string(),
        },
        _ => next_url.to_string(),
    }
}

/// Does this request carry credentials a cache must not replay
/// around? Only `Authorization` counts for RFC 9111 section
/// 3.5; cookies are the jar's business (Vary/no-store/private
/// are the server's tools there, as in browsers).
fn request_has_authorization(request: &HttpRequest) -> bool {
    request
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("authorization"))
}

/// Resolve `href` against `base`. Returns None for fragment-only
/// links to the same document handled by caller? No: fragment
/// links resolve to base+fragment so the UI can note them.
/// mailto/tel/javascript etc. return None (not navigable here).
pub fn resolve_url(base: &str, href: &str) -> Option<String> {
    let cleaned = crate::url::preprocess_url_input(href);
    let href = cleaned.as_str();
    if href.is_empty() {
        return Some(base.to_string());
    }
    let lower = href.to_ascii_lowercase();
    for scheme in [
        "javascript:",
        "vbscript:",
        "mailto:",
        "tel:",
        "sms:",
        "about:",
    ] {
        if lower.starts_with(scheme) {
            return None;
        }
    }
    if lower.starts_with("data:") || lower.starts_with("crabby://") {
        return Some(href.to_string());
    }
    if href.contains("://") {
        return parse_absolute(href).map(|u| u.display());
    }
    if let Some(rest) = href.strip_prefix("//") {
        let scheme = base.split("://").next().unwrap_or("https");
        return parse_absolute(&format!("{scheme}://{rest}")).map(|u| u.display());
    }
    // Split base into origin + path.
    let (origin, base_path) = match parse_absolute(base) {
        Some(u) => {
            let mut path = u.path.clone();
            if let Some(q) = &u.query {
                path.push('?');
                path.push_str(q);
            }
            (u.origin(), path)
        }
        None if base.starts_with("data:") => return None,
        None => return Some(href.to_string()),
    };
    if let Some(frag) = href.strip_prefix('#') {
        let path = base_path.split('#').next().unwrap_or("/");
        return Some(format!("{origin}{path}#{frag}"));
    }
    if href.starts_with('?') {
        let path = base_path.split(['?', '#']).next().unwrap_or("/");
        return Some(format!("{origin}{path}{href}"));
    }
    if href.starts_with('/') {
        return parse_absolute(&format!("{origin}{href}")).map(|u| u.display());
    }
    let dir = {
        let path = base_path.split(['?', '#']).next().unwrap_or("/");
        match path.rfind('/') {
            Some(i) => &path[..=i],
            None => "/",
        }
    };
    parse_absolute(&format!("{origin}{dir}{href}")).map(|u| u.display())
}

pub fn percent_decode_bytes(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let mut n = 0u32;
        let mut pad = 0;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
            } else {
                n |= val(b)? << (18 - 6 * i);
            }
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 && pad < 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 && pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

// ------------------------------------------------------------------ fetch

#[derive(Clone, Debug)]
pub struct Fetched {
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub body: String,
    /// Raw response bytes (image subresources decode from these;
    /// `body` is the lossy text view of the same payload).
    pub bytes: Vec<u8>,
    pub is_html: bool,
    /// Response headers as sent (names lowercased by the parser
    /// only where noted; duplicates preserved, e.g. Set-Cookie).
    /// JS `Response.headers` filters forbidden names out.
    pub headers: Vec<(String, String)>,
    /// Reason phrase from the status line ("OK", "Not Found"...).
    pub status_text: String,
    /// Bytes hit the download cap (32 MiB for documents):
    /// a download of this response must be refused, never
    /// saved partial.
    pub truncated: bool,
    /// Rendered text hit the 2 MiB page cap while `bytes`
    /// still holds the full (<=32 MiB) download payload.
    pub body_truncated: bool,
    /// Served from the HTTP cache (fresh, or revalidated by 304).
    pub from_cache: bool,
}

#[derive(Debug)]
pub enum FetchError {
    Unsupported(String),
    Io(String),
    Tls(String),
    Http { status: u16, reason: String },
    TooLarge,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Unsupported(m) => write!(f, "{m}"),
            FetchError::Io(m) => write!(f, "could not load page: {m}"),
            FetchError::Tls(m) => write!(f, "secure connection failed: {m}"),
            FetchError::Http { status, reason } => {
                write!(f, "server returned {status} {reason}")
            }
            FetchError::TooLarge => write!(
                f,
                "response is larger than the engine limit (2 MiB page / 32 MiB download)"
            ),
        }
    }
}
impl std::error::Error for FetchError {}

type FetchResult<T> = Result<T, FetchError>;

fn io_err(e: std::io::Error) -> FetchError {
    FetchError::Io(e.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FetchKind {
    Document,
    /// Stylesheet/script/fetch() subresource: text payloads only.
    Subresource,
    /// Binary subresource (images, webfonts): larger cap,
    /// payload returned as bytes, content type sniffed by the
    /// decoder (image/font magic), not trusted from headers.
    Binary,
    /// JS `fetch()`: any content type, non-2xx is a response
    /// (not an error), cache bypassed, custom headers/body.
    FetchApi,
}

/// Process-wide cookie jar + HTTP cache. In-memory by default;
/// the shell may call [`open_net_state`] to persist under a
/// profile directory. Nothing touches disk before that.
fn net_state() -> &'static std::sync::Mutex<crate::netstate::NetState> {
    static STATE: std::sync::OnceLock<std::sync::Mutex<crate::netstate::NetState>> =
        std::sync::OnceLock::new();
    STATE.get_or_init(|| std::sync::Mutex::new(crate::netstate::NetState::new()))
}

fn lock_net() -> std::sync::MutexGuard<'static, crate::netstate::NetState> {
    net_state().lock().unwrap_or_else(|e| e.into_inner())
}

/// Open persistent cookie/cache storage under `dir`
/// (`cookies.txt` + `cache/`), replacing the in-memory state.
pub fn open_net_state(dir: &std::path::Path) -> std::io::Result<()> {
    let state = crate::netstate::NetState::open(dir)?;
    *lock_net() = state;
    Ok(())
}

pub fn set_block_third_party_cookies(block: bool) {
    lock_net().block_third_party_cookies = block;
}

pub fn cookie_count() -> usize {
    lock_net().cookies.len()
}

pub fn cache_bytes() -> u64 {
    lock_net().cache.bytes()
}

pub fn clear_cookies() -> usize {
    let mut state = lock_net();
    let n = state.cookies.clear();
    state.save_cookies();
    // HSTS pins are site data too (and a known tracking
    // vector when kept after cookies are cleared), so
    // clearing cookies/site data drops them as in browsers.
    if state.hsts.clear() > 0 {
        state.save_hsts();
    }
    n
}

/// Number of hosts currently pinned by HSTS (privacy UI /
/// agent reporting; hosts themselves are not exposed).
pub fn hsts_pinned_count() -> usize {
    lock_net().hsts.len()
}

/// Rewrite `url` to https when its host is HSTS-pinned.
/// `url` rewritten to https when its host is HSTS-pinned,
/// else unchanged. Load sites call this before CSP/mixed-
/// content checks so a pinned http subresource on an https
/// page is upgraded (browser behavior) instead of blocked
/// as mixed content, and CSP source matching sees the URL
/// that will actually be fetched.
pub fn hsts_upgraded_url(url: &str) -> String {
    hsts_upgrade(url).unwrap_or_else(|| url.to_string())
}

fn hsts_upgrade(url: &str) -> Option<String> {
    lock_net()
        .hsts
        .upgrade_url(url, crate::netstate::now_unix())
}

pub fn clear_cache() -> u64 {
    lock_net().cache.clear()
}

/// `document.cookie` getter for a document URL.
pub fn document_cookie(url: &str) -> String {
    lock_net()
        .cookies
        .document_cookie(url, crate::netstate::now_unix())
}

/// `document.cookie = "..."` write. HttpOnly is refused.
pub fn set_document_cookie(url: &str, value: &str) -> bool {
    let mut state = lock_net();
    let stored = state
        .cookies
        .store_from_script(url, value, crate::netstate::now_unix());
    if stored {
        state.save_cookies();
    }
    stored
}

/// Who a request is for, for cookie SameSite/third-party rules.
#[derive(Clone, Debug)]
struct RequestContext {
    top_level_host: Option<String>,
    /// Scheme of the top-level/initiator document, for
    /// schemeful same-site cookie decisions.
    top_level_scheme: Option<String>,
    top_level_navigation: bool,
    /// Agent downloads: every hop must stay on a public host
    /// (literal and, when resolvable without a proxy, DNS).
    require_public: bool,
    /// Client (page) URL issuing the request, for service
    /// worker control checks. None for top-level navigations.
    client_url: Option<String>,
    /// Service worker script update / importScripts fetch:
    /// never intercepted (a worker must not intercept its own
    /// update).
    bypass_service_worker: bool,
    /// Referrer policy of the issuing document (element
    /// policy already folded in by the caller where the
    /// loader captures it).
    referrer_policy: ReferrerPolicy,
    /// Navigation initiator URL for the Referer header
    /// (link click / form / script navigation). Distinct
    /// from `client_url`, which is service-worker control
    /// context and stays None for navigations.
    referrer_url: Option<String>,
}

impl RequestContext {
    fn navigation() -> Self {
        RequestContext {
            top_level_host: None,
            top_level_scheme: None,
            top_level_navigation: true,
            require_public: false,
            client_url: None,
            bypass_service_worker: false,
            referrer_policy: ReferrerPolicy::default(),
            referrer_url: None,
        }
    }
    fn subresource(top_level_url: Option<&str>) -> Self {
        Self::subresource_with_policy(top_level_url, ReferrerPolicy::default())
    }
    fn subresource_with_policy(
        top_level_url: Option<&str>,
        referrer_policy: ReferrerPolicy,
    ) -> Self {
        let top_parsed = top_level_url.and_then(|u| parse_absolute(u));
        RequestContext {
            top_level_host: top_parsed.as_ref().map(|u| u.host.clone()),
            top_level_scheme: top_parsed.map(|u| u.scheme),
            top_level_navigation: false,
            require_public: false,
            client_url: top_level_url.map(|u| u.to_string()),
            bypass_service_worker: false,
            referrer_policy,
            referrer_url: top_level_url.map(|u| u.to_string()),
        }
    }
}

/// A response supplied by a service worker fetch handler
/// (`respondWith`), re-entering the normal pipeline through
/// `fetched_from_parts` (content-type gating, caps, charset).
/// Cookies are never stored from it and it never enters the
/// HTTP cache: only network responses do either.
#[derive(Clone, Debug)]
pub struct InterceptedResponse {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Fetch interception hook, installed by the JS layer (the
/// engine cannot depend on the interpreter). Called at the
/// `fetch_kind` choke point for http/https requests with
/// (url, request, client_url, is_navigation). `None` falls
/// through to the network; `Some(Err(msg))` is a network
/// error (a rejected `respondWith`); `Some(Ok(parts))` is the
/// worker's response.
pub type FetchInterceptor =
    fn(&str, &HttpRequest, Option<&str>, bool) -> Option<Result<InterceptedResponse, String>>;

fn fetch_interceptor() -> &'static std::sync::OnceLock<FetchInterceptor> {
    static HOOK: std::sync::OnceLock<FetchInterceptor> = std::sync::OnceLock::new();
    &HOOK
}

/// Install the service worker fetch interceptor (first wins;
/// the JS layer installs it when a page realm is created).
pub fn set_fetch_interceptor(hook: FetchInterceptor) {
    let _ = fetch_interceptor().set(hook);
}

/// Redirect handling for one request (fetch `redirect` init).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RedirectMode {
    #[default]
    Follow,
    /// Return the 3xx response itself.
    Manual,
    /// Fail on any redirect.
    Error,
}

/// Fetch credentials mode (`fetch()` init `credentials`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CredentialsMode {
    /// Cookies only same-origin (the fetch default).
    #[default]
    SameOrigin,
    /// Cookies even cross-origin (CORS credentialed mode).
    Include,
    /// Never send or store cookies.
    Omit,
}

/// One HTTP request to send (form submissions and JS `fetch()`
/// carry a body and custom headers).
#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// Custom headers. Forbidden names (Host, Content-Length,
    /// Cookie, Connection, Proxy-*, Sec-*, User-Agent,
    /// Content-Type -- use `content_type`) are dropped at send
    /// time; values with CR/LF are dropped whole.
    pub headers: Vec<(String, String)>,
    pub redirect: RedirectMode,
    /// Serialized origin to send as `Origin:` (CORS requests
    /// and POSTs). Set by the engine/JS layer, never by page
    /// script -- `Origin` stays a forbidden custom header.
    pub origin: Option<String>,
    pub credentials: CredentialsMode,
    /// Explicit referrer URL (fetch() `referrer` init, form
    /// document). `None` falls back to the request context's
    /// client/initiator URL. An empty string suppresses the
    /// header entirely (fetch() `referrer: ""`).
    pub referrer_url: Option<String>,
    /// Explicit referrer policy (fetch() `referrerPolicy`
    /// init, form document). `None` uses the context's.
    pub referrer_policy: Option<ReferrerPolicy>,
    /// fetch() cache mode; navigations/subresources use the
    /// default (normal HTTP cache behaviour).
    pub cache: crate::netstate::CacheMode,
}

impl HttpRequest {
    pub fn get() -> Self {
        HttpRequest {
            method: "GET".into(),
            content_type: None,
            body: Vec::new(),
            headers: Vec::new(),
            redirect: RedirectMode::Follow,
            origin: None,
            credentials: CredentialsMode::SameOrigin,
            referrer_url: None,
            referrer_policy: None,
            cache: crate::netstate::CacheMode::Default,
        }
    }
    pub fn post(content_type: &str, body: Vec<u8>) -> Self {
        HttpRequest {
            method: "POST".into(),
            content_type: Some(content_type.to_string()),
            body,
            headers: Vec::new(),
            redirect: RedirectMode::Follow,
            origin: None,
            credentials: CredentialsMode::SameOrigin,
            referrer_url: None,
            referrer_policy: None,
            cache: crate::netstate::CacheMode::Default,
        }
    }
    /// Ranged GET for download resume (Leap-19): `Range:
    /// bytes=<from>-` plus `If-Range: <validator>` when a
    /// strong validator is held. The validator is cleaned
    /// by the caller (library::clean_validator); CR/LF
    /// values are dropped at send time regardless.
    pub fn range_get(from: u64, if_range: Option<&str>) -> Self {
        let mut headers = vec![("Range".to_string(), format!("bytes={from}-"))];
        if let Some(validator) = if_range {
            headers.push(("If-Range".to_string(), validator.to_string()));
        }
        // Inherit the navigation-GET defaults for the fields
        // main added after this branch diverged (origin: none,
        // credentials: same-origin, referrer: context default),
        // matching fetch()/fetch_download; only the Range /
        // If-Range headers differ.
        HttpRequest {
            headers,
            ..HttpRequest::get()
        }
    }
    fn has_range(&self) -> bool {
        self.headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("range"))
    }
    fn is_get(&self) -> bool {
        self.method.eq_ignore_ascii_case("GET")
    }
    fn is_get_or_head(&self) -> bool {
        self.is_get() || self.method.eq_ignore_ascii_case("HEAD")
    }
    /// Safe method (RFC 9110): GET/HEAD/OPTIONS/TRACE. Drives
    /// the Lax top-level-navigation cookie rule.
    fn is_safe_method(&self) -> bool {
        ["GET", "HEAD", "OPTIONS", "TRACE"]
            .iter()
            .any(|m| self.method.eq_ignore_ascii_case(m))
    }
}

/// Standard reason phrase, for responses rebuilt from cache or
/// synthesized locally (data:/file:) where no status line exists.
pub fn status_text_for(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// Fetch one document. Synchronous (labeled limit); callers run it
/// on navigation. Supports file/data/http/https only.
pub fn fetch(url: &str) -> FetchResult<Fetched> {
    fetch_kind(
        url,
        FetchKind::Document,
        &HttpRequest::get(),
        &RequestContext::navigation(),
    )
}

/// Fetch an agent-requested download: public http/https only
/// (see [`validate_download_url`]), every redirect hop stays
/// public and never downgrades https->http, and resolved
/// addresses are checked public when no proxy is in play
/// (DNS-rebinding guard; a proxy resolves remotely and the
/// literal-host guard still applies). Cookies are recomputed
/// per hop by the jar, so a cross-origin redirect never
/// carries the previous origin's cookies.
pub fn fetch_download(url: &str) -> FetchResult<Fetched> {
    let url = validate_download_url(url).map_err(FetchError::Unsupported)?;
    let mut ctx = RequestContext::navigation();
    ctx.require_public = true;
    fetch_kind(&url, FetchKind::Document, &HttpRequest::get(), &ctx)
}

/// Top-level navigation initiated from another page (link
/// click): SameSite=Strict cookies are withheld cross-site,
/// Lax cookies are sent on the GET, as in real browsers.
pub fn fetch_from(url: &str, initiator_url: &str) -> FetchResult<Fetched> {
    fetch_from_with_policy(url, initiator_url, ReferrerPolicy::default())
}

/// [`fetch_from`] with the initiating document's (or the
/// clicked element's) referrer policy, so a page that set
/// `Referrer-Policy: no-referrer` or a `rel="noreferrer"`
/// link does not leak its URL on navigation.
pub fn fetch_from_with_policy(
    url: &str,
    initiator_url: &str,
    referrer_policy: ReferrerPolicy,
) -> FetchResult<Fetched> {
    let initiator = parse_absolute(initiator_url);
    let ctx = RequestContext {
        top_level_host: initiator.as_ref().map(|u| u.host.clone()),
        top_level_scheme: initiator.map(|u| u.scheme),
        top_level_navigation: true,
        require_public: false,
        client_url: None,
        bypass_service_worker: false,
        referrer_policy,
        referrer_url: Some(initiator_url.to_string()),
    };
    fetch_kind(url, FetchKind::Document, &HttpRequest::get(), &ctx)
}

/// Fetch a document with an explicit method/body (form POST).
/// Only http/https carry a body; file/data refuse non-GET.
pub fn fetch_request(url: &str, request: &HttpRequest) -> FetchResult<Fetched> {
    fetch_kind(
        url,
        FetchKind::Document,
        request,
        &RequestContext::navigation(),
    )
}

/// [`fetch_request`] for a top-level navigation initiated by
/// another document (form POST): SameSite compares against the
/// initiator, so Strict cookies are withheld cross-site and
/// Lax-by-default cookies get only the Lax-Allow-Unsafe grace
/// window, exactly as a browser treats a cross-site form post.
/// Without this the POST looked like a typed navigation and
/// every cookie rode along.
pub fn fetch_request_from(
    url: &str,
    request: &HttpRequest,
    initiator_url: &str,
    referrer_policy: ReferrerPolicy,
) -> FetchResult<Fetched> {
    let initiator = parse_absolute(initiator_url);
    let ctx = RequestContext {
        top_level_host: initiator.as_ref().map(|u| u.host.clone()),
        top_level_scheme: initiator.map(|u| u.scheme),
        top_level_navigation: true,
        require_public: false,
        client_url: None,
        bypass_service_worker: false,
        referrer_policy,
        referrer_url: Some(initiator_url.to_string()),
    };
    fetch_kind(url, FetchKind::Document, request, &ctx)
}

/// Ranged download-resume fetch (Leap-19): a real
/// `Range`/`If-Range` GET feeding the streaming
/// `PartDownload` writer. Service-worker interception and
/// the HTTP cache are bypassed (a cached or worker-synthesized
/// body must never be spliced onto held bytes; the caller
/// applies `downloads::range_verdict` to the status/headers
/// before appending). Only http/https can range; file/data
/// refuse so the caller restarts honestly.
pub fn fetch_range(url: &str, from: u64, if_range: Option<&str>) -> FetchResult<Fetched> {
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err(FetchError::Unsupported(
            "only http/https downloads can resume with Range".into(),
        ));
    }
    let mut ctx = RequestContext::navigation();
    ctx.bypass_service_worker = true;
    fetch_kind(
        url,
        FetchKind::Document,
        &HttpRequest::range_get(from, if_range),
        &ctx,
    )
}

/// Fetch a text subresource (external CSS/JS, JS `fetch()`).
/// Same transports and caps as [`fetch`], but CSS/JS/JSON/plain
/// text content types are accepted and binary is refused.
pub fn fetch_subresource(url: &str) -> FetchResult<Fetched> {
    fetch_kind(
        url,
        FetchKind::Subresource,
        &HttpRequest::get(),
        &RequestContext::subresource(None),
    )
}

/// Subresource fetch that knows its top-level document, so
/// third-party cookie rules can apply.
pub fn fetch_subresource_from(url: &str, top_level_url: &str) -> FetchResult<Fetched> {
    fetch_subresource_with_referrer(url, top_level_url, ReferrerPolicy::default())
}

/// [`fetch_subresource_from`] with the issuing document's
/// (or element's) referrer policy.
pub fn fetch_subresource_with_referrer(
    url: &str,
    top_level_url: &str,
    referrer_policy: ReferrerPolicy,
) -> FetchResult<Fetched> {
    fetch_kind(
        url,
        FetchKind::Subresource,
        &HttpRequest::get(),
        &RequestContext::subresource_with_policy(Some(top_level_url), referrer_policy),
    )
}

/// JS `fetch()` request: any method/headers/body, any response
/// content type, non-2xx resolves as a response, redirects per
/// `request.redirect`, HTTP cache bypassed (see module docs).
/// Only http/https carry a body; file/data refuse non-GET.
pub fn fetch_api(url: &str, top_level_url: &str, request: &HttpRequest) -> FetchResult<Fetched> {
    fetch_kind(
        url,
        FetchKind::FetchApi,
        request,
        &RequestContext::subresource(Some(top_level_url)),
    )
}

/// Fetch a service worker script (or an `importScripts`
/// target): subresource rules, but interception is bypassed
/// and the HTTP cache is not consulted for the script itself
/// per the update algorithm's default (`updateViaCache:
/// imports` -- the main script bypasses, imports may cache;
/// this slice bypasses both, labeled in SERVICE_WORKER.md).
pub fn fetch_worker_script(url: &str, top_level_url: &str) -> FetchResult<Fetched> {
    let mut ctx = RequestContext::subresource(Some(top_level_url));
    ctx.bypass_service_worker = true;
    fetch_kind(url, FetchKind::FetchApi, &HttpRequest::get(), &ctx)
}

/// Fetch a binary subresource (images). Same transports, redirect,
/// proxy, cookie and cache rules as [`fetch`]; 8 MiB cap. Returns
/// (final URL, content type, bytes).
pub fn fetch_binary(url: &str) -> FetchResult<(String, String, Vec<u8>)> {
    fetch_binary_from(url, None)
}

/// [`fetch_binary`] with a top-level document for third-party
/// cookie rules.
pub fn fetch_binary_from(
    url: &str,
    top_level_url: Option<&str>,
) -> FetchResult<(String, String, Vec<u8>)> {
    fetch_binary_with_referrer(url, top_level_url, ReferrerPolicy::default())
}

/// [`fetch_binary_from`] with the issuing document's (or
/// element's) referrer policy.
pub fn fetch_binary_with_referrer(
    url: &str,
    top_level_url: Option<&str>,
    referrer_policy: ReferrerPolicy,
) -> FetchResult<(String, String, Vec<u8>)> {
    let fetched = fetch_binary_fetched_with_referrer(url, top_level_url, referrer_policy)?;
    Ok((fetched.final_url, fetched.content_type, fetched.bytes))
}

/// [`fetch_binary_with_referrer`] keeping the whole
/// [`Fetched`] (response headers included), for callers
/// that must run CORP/COEP checks before using the bytes.
pub fn fetch_binary_fetched_with_referrer(
    url: &str,
    top_level_url: Option<&str>,
    referrer_policy: ReferrerPolicy,
) -> FetchResult<Fetched> {
    fetch_kind(
        url,
        FetchKind::Binary,
        &HttpRequest::get(),
        &RequestContext::subresource_with_policy(top_level_url, referrer_policy),
    )
}

pub const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;

fn fetch_kind(
    url: &str,
    kind: FetchKind,
    request: &HttpRequest,
    ctx: &RequestContext,
) -> FetchResult<Fetched> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("data:") {
        if !request.is_get() {
            return Err(FetchError::Unsupported(
                "only GET can load a data: URL".into(),
            ));
        }
        return fetch_data(url, kind);
    }
    // HSTS: a pinned host's http URL is rewritten to https
    // before anything else (mixed-content check, service
    // worker interception, network), so no cleartext request
    // for a known-https host ever leaves. Redirect hops are
    // rewritten again in fetch_http_via_ctx.
    let upgraded;
    let url = match hsts_upgrade(url) {
        Some(u) => {
            upgraded = u;
            upgraded.as_str()
        }
        None => url,
    };
    let parsed = parse_absolute(url)
        .ok_or_else(|| FetchError::Unsupported(format!("not a valid URL: {url}")))?;
    // A public page must not read local files or private
    // services through subresource / fetch() loads (the
    // response would be readable by page script). Top-level
    // navigation by the user is not restricted here; agent
    // downloads go through fetch_download's stricter policy.
    if !ctx.top_level_navigation {
        if let Some(top_host) = &ctx.top_level_host {
            let top_space = host_address_space(top_host);
            if parsed.scheme == "file" && top_space == AddressSpace::Public {
                return Err(FetchError::Unsupported(
                    "file: subresource load from a web page was refused".into(),
                ));
            }
            if matches!(parsed.scheme.as_str(), "http" | "https")
                && host_address_space(&parsed.host) < top_space
            {
                return Err(FetchError::Unsupported(format!(
                    "subresource load of non-public host {} from a public page was refused",
                    parsed.host
                )));
            }
        }
    }
    // Mixed-content backstop: an https document's
    // subresource/fetch/worker loads may not go to http
    // (loopback exempt). Passive images and
    // upgrade-insecure-requests loads are rewritten to https
    // by the document-level check before reaching here, so
    // anything still http at this choke point is active
    // mixed content. Top-level navigation is exempt.
    if !ctx.top_level_navigation && parsed.scheme == "http" {
        if let Some(client) = &ctx.client_url {
            if let Some(client_parsed) = parse_absolute(client) {
                if client_parsed.scheme == "https" && !crate::url::is_local_host(&parsed.host) {
                    return Err(FetchError::Unsupported(format!(
                        "mixed content blocked: https page may not load http subresource {}",
                        parsed.display()
                    )));
                }
            }
        }
    }
    match parsed.scheme.as_str() {
        "file" => {
            if !request.is_get() {
                return Err(FetchError::Unsupported(
                    "only GET can load a file: URL".into(),
                ));
            }
            fetch_file(&parsed, kind)
        }
        "http" | "https" => {
            let url = parsed.display();
            // Service worker interception at the single fetch
            // choke point: controlled navigations, subresources
            // and JS fetch() are offered to the worker first.
            // Agent downloads (require_public) and worker script
            // updates bypass. A rejected respondWith is a
            // network error; no respondWith falls through.
            if !ctx.bypass_service_worker && !ctx.require_public {
                if let Some(hook) = fetch_interceptor().get() {
                    if let Some(result) = hook(
                        &url,
                        request,
                        ctx.client_url.as_deref(),
                        ctx.top_level_navigation,
                    ) {
                        return match result {
                            Ok(parts) => fetched_from_parts(
                                &url,
                                parts.status,
                                &parts.status_text,
                                &parts.headers,
                                &parts.body,
                                kind,
                                false,
                            ),
                            Err(message) => Err(FetchError::Io(format!(
                                "service worker fetch handler failed: {message}"
                            ))),
                        };
                    }
                }
            }
            fetch_http(&url, kind, request, ctx)
        }
        other => Err(FetchError::Unsupported(format!(
            "scheme {other}:// cannot be loaded by the engine yet"
        ))),
    }
}

/// Content types the binary subresource path accepts. The
/// payload is still magic-sniffed by its decoder; this only
/// stops obviously-wrong types (HTML error pages served as
/// fonts/images) at the fetch layer.
fn is_binary_mime(mime: &str) -> bool {
    mime.starts_with("image/")
        || mime.starts_with("font/")
        || matches!(
            mime,
            "application/octet-stream"
                | "application/font-woff"
                | "application/font-woff2"
                | "application/x-font-woff"
                | "application/x-font-ttf"
                | "application/x-font-otf"
                | "application/x-font-truetype"
                | "application/x-font-opentype"
        )
}

fn fetch_data(url: &str, kind: FetchKind) -> FetchResult<Fetched> {
    let rest = &url[5..];
    let (meta, data) = rest
        .split_once(',')
        .ok_or_else(|| FetchError::Unsupported("malformed data URL (no comma)".into()))?;
    let meta_lower = meta.to_ascii_lowercase();
    let mime = meta_lower.split(';').next().unwrap_or("").trim();
    let is_html = match mime {
        "" | "text/plain" => false,
        "text/html" | "application/xhtml+xml" => true,
        other if kind == FetchKind::Binary && is_binary_mime(other) => false,
        other
            if kind == FetchKind::Subresource
                && (other.starts_with("text/")
                    || matches!(
                        other,
                        "application/javascript" | "application/ecmascript" | "application/json"
                    )) =>
        {
            false
        }
        other if kind == FetchKind::Binary && (is_binary_mime(other) || other.is_empty()) => false,
        _ if kind == FetchKind::FetchApi => false,
        // Document navigations accept any type: the shell
        // renders what it can and downloads the rest.
        _ if kind == FetchKind::Document => false,
        other => {
            return Err(FetchError::Unsupported(format!(
                "data:{other} cannot be loaded as a subresource"
            )))
        }
    };
    let bytes = if meta_lower.ends_with(";base64") {
        base64_decode(data)
            .ok_or_else(|| FetchError::Unsupported("invalid base64 in data URL".into()))?
    } else {
        percent_decode_bytes(data)
    };
    let cap = match kind {
        FetchKind::Binary => MAX_IMAGE_BYTES,
        FetchKind::Document => MAX_DOWNLOAD_BYTES,
        _ => MAX_BODY_BYTES,
    };
    if bytes.len() > cap {
        return Err(FetchError::TooLarge);
    }
    let body_is_truncated = bytes.len() > MAX_BODY_BYTES;
    Ok(Fetched {
        final_url: url.to_string(),
        status: 200,
        content_type: if mime.is_empty() {
            "text/plain".into()
        } else {
            mime.to_string()
        },
        body: if kind == FetchKind::Binary
            || (kind == FetchKind::Document
                && !matches!(
                    mime,
                    "" | "text/plain" | "text/html" | "application/xhtml+xml"
                ))
        {
            String::new()
        } else {
            // Render text caps at the page limit; `bytes`
            // keeps the full download payload.
            decode_body(
                &bytes[..bytes.len().min(MAX_BODY_BYTES)],
                charset_of(&meta_lower),
            )
        },
        bytes,
        is_html: is_html && kind != FetchKind::FetchApi,
        headers: vec![(
            "content-type".into(),
            if mime.is_empty() {
                "text/plain".into()
            } else {
                mime.to_string()
            },
        )],
        status_text: "OK".into(),
        truncated: false,
        body_truncated: kind == FetchKind::Document
            && matches!(
                mime,
                "" | "text/plain" | "text/html" | "application/xhtml+xml"
            )
            && body_is_truncated,
        from_cache: false,
    })
}

fn fetch_file(parsed: &crate::url::ParsedUrl, kind: FetchKind) -> FetchResult<Fetched> {
    if !parsed.host.is_empty() && parsed.host != "localhost" {
        return Err(FetchError::Unsupported(
            "file:// URLs with a remote host are not loaded".into(),
        ));
    }
    let path = String::from_utf8_lossy(&percent_decode_bytes(&parsed.path)).into_owned();
    // file:///C:/path parses to path "/C:/path"; the filesystem
    // path is "C:/path".
    let path = if path.len() >= 3
        && path.as_bytes()[0] == b'/'
        && path.as_bytes()[1].is_ascii_alphabetic()
        && path.as_bytes()[2] == b':'
    {
        path[1..].to_string()
    } else {
        path
    };
    let meta = std::fs::metadata(&path).map_err(io_err)?;
    if meta.is_dir() {
        // Directory listing as a simple link page (real, labeled).
        let mut items = String::new();
        let mut entries: Vec<_> = std::fs::read_dir(&path)
            .map_err(io_err)?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries.iter().take(500) {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            items.push_str(&format!(
                "<li><a href=\"{}\">{}{}</a></li>",
                escape_html(&name.replace(' ', "%20")),
                escape_html(&name),
                if is_dir { "/" } else { "" }
            ));
        }
        return Ok(Fetched {
            final_url: parsed.display(),
            status: 200,
            content_type: "text/html".into(),
            body: format!(
                "<html><head><title>Index of {}</title></head><body>\
                 <h1>Index of {}</h1><p>Local directory listing generated by Crabby Browser.</p>\
                 <ul>{}</ul></body></html>",
                escape_html(&path),
                escape_html(&path),
                items
            ),
            bytes: Vec::new(),
            is_html: true,
            headers: vec![("content-type".into(), "text/html".into())],
            status_text: "OK".into(),
            truncated: entries.len() > 500,
            body_truncated: entries.len() > 500,
            from_cache: false,
        });
    }
    let lower_path = path.to_ascii_lowercase();
    let ext_mime = mime_for_path(&lower_path);
    let cap = match kind {
        FetchKind::Binary => MAX_IMAGE_BYTES,
        FetchKind::Document => MAX_DOWNLOAD_BYTES,
        _ => MAX_BODY_BYTES,
    };
    // Read at most cap+1 bytes so a huge local file cannot
    // exhaust memory before the cap is applied.
    let bytes = {
        use std::io::Read as _;
        let mut file = std::fs::File::open(&path).map_err(io_err)?;
        let mut buf = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take((cap + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(io_err)?;
        buf
    };
    let truncated = bytes.len() > cap;
    let bytes = &bytes[..bytes.len().min(cap)];
    let sniffed_html = sniff_html(bytes);
    let is_html =
        (matches!(ext_mime, Some("text/html")) || sniffed_html) && kind == FetchKind::Document;
    if kind == FetchKind::Subresource && bytes.contains(&0) {
        return Err(FetchError::Unsupported(format!(
            "{path} is not a text subresource"
        )));
    }
    let content_type = if is_html {
        "text/html".to_string()
    } else if let Some(mime) = ext_mime {
        mime.to_string()
    } else if bytes.contains(&0) {
        "application/octet-stream".to_string()
    } else {
        "text/plain".to_string()
    };
    let textual = matches!(
        content_type.as_str(),
        "text/html" | "text/plain" | "text/markdown" | "text/css" | "text/javascript"
    );
    Ok(Fetched {
        final_url: parsed.display(),
        status: 200,
        content_type: content_type.clone(),
        body: if kind == FetchKind::Binary || !textual {
            String::new()
        } else {
            decode_body(&bytes[..bytes.len().min(MAX_BODY_BYTES)], None)
        },
        bytes: bytes.to_vec(),
        is_html,
        headers: vec![("content-type".into(), content_type)],
        status_text: "OK".into(),
        truncated,
        body_truncated: textual && bytes.len() > MAX_BODY_BYTES,
        from_cache: false,
    })
}

fn mime_for_path(lower_path: &str) -> Option<&'static str> {
    let ext = lower_path.rsplit('.').next()?;
    Some(match ext {
        "html" | "htm" | "xhtml" => "text/html",
        "txt" | "log" => "text/plain",
        "md" => "text/markdown",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "tar" => "application/x-tar",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "mp3" => "audio/mpeg",
        "mp4" => "video/mp4",
        "csv" => "text/csv",
        _ => return None,
    })
}

fn sniff_html(bytes: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).to_ascii_lowercase();
    let head = head.trim_start();
    head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.starts_with("<head")
        || head.starts_with("<body")
}

fn charset_of(content_type: &str) -> Option<String> {
    content_type
        .split(';')
        .filter_map(|p| p.trim().strip_prefix("charset="))
        .next()
        .map(|c| c.trim_matches('"').to_ascii_lowercase())
}

/// UTF-8, or windows-1252/latin-1 mapping for legacy pages.
/// Other charsets decode lossy (labeled limit in README).
pub fn decode_body(bytes: &[u8], charset: Option<String>) -> String {
    let charset = charset.unwrap_or_default();
    if charset.contains("1252") || charset.contains("latin") || charset.contains("iso-8859") {
        return bytes
            .iter()
            .map(|&b| match b {
                0x80 => '\u{20ac}',
                0x82 => '\u{201a}',
                0x83 => '\u{0192}',
                0x84 => '\u{201e}',
                0x85 => '\u{2026}',
                0x86 => '\u{2020}',
                0x87 => '\u{2021}',
                0x88 => '\u{02c6}',
                0x89 => '\u{2030}',
                0x8a => '\u{0160}',
                0x8b => '\u{2039}',
                0x8c => '\u{0152}',
                0x8e => '\u{017d}',
                0x91 => '\u{2018}',
                0x92 => '\u{2019}',
                0x93 => '\u{201c}',
                0x94 => '\u{201d}',
                0x95 => '\u{2022}',
                0x96 => '\u{2013}',
                0x97 => '\u{2014}',
                0x98 => '\u{02dc}',
                0x99 => '\u{2122}',
                0x9a => '\u{0161}',
                0x9b => '\u{203a}',
                0x9c => '\u{0153}',
                0x9e => '\u{017e}',
                0x9f => '\u{0178}',
                _ => b as char,
            })
            .collect();
    }
    // Honor a <meta charset=...> in the first kilobyte.
    if charset.is_empty() {
        let head = String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).to_ascii_lowercase();
        if let Some(pos) = head.find("charset") {
            let tail = &head[pos..];
            if tail.contains("1252") || tail.contains("latin") || tail.contains("iso-8859") {
                return decode_body(bytes, Some("windows-1252".into()));
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// HTTP proxy from the environment (`HTTPS_PROXY`/`HTTP_PROXY`/
/// `ALL_PROXY`, `NO_PROXY` honored). Credentials are held only as
/// a ready-to-send Basic value and never logged or displayed.
#[derive(Clone)]
struct Proxy {
    host: String,
    port: u16,
    authorization: Option<String>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Proxy({}:{}, auth={})",
            self.host,
            self.port,
            self.authorization.is_some()
        )
    }
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn parse_proxy(raw: &str) -> Option<Proxy> {
    let rest = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
        .unwrap_or(raw);
    let authority = rest.split('/').next().unwrap_or("");
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((user, hp)) => (Some(user), hp),
        None => (None, authority),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (hostport.to_string(), 3128),
    };
    if host.is_empty() {
        return None;
    }
    let authorization = userinfo.map(|user| {
        let decoded = String::from_utf8_lossy(&percent_decode_bytes(user)).into_owned();
        format!("Basic {}", base64_encode(decoded.as_bytes()))
    });
    Some(Proxy {
        host,
        port,
        authorization,
    })
}

fn proxy_from_env(scheme: &str, host: &str) -> Option<Proxy> {
    if host == "localhost" || host == "127.0.0.1" || host == "::1" {
        return None;
    }
    if let Ok(no_proxy) = std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy")) {
        for entry in no_proxy.split(',') {
            let entry = entry.trim().trim_start_matches('.');
            if !entry.is_empty() && (host == entry || host.ends_with(&format!(".{entry}"))) {
                return None;
            }
        }
    }
    for name in [
        format!("{}_proxy", scheme),
        format!("{}_PROXY", scheme.to_ascii_uppercase()),
        "all_proxy".to_string(),
        "ALL_PROXY".to_string(),
    ] {
        if let Ok(value) = std::env::var(&name) {
            if !value.trim().is_empty() {
                return parse_proxy(value.trim());
            }
        }
    }
    None
}

fn tcp_connect(host: &str, port: u16) -> FetchResult<TcpStream> {
    let mut last_err: Option<std::io::Error> = None;
    for addr in (host, port).to_socket_addrs().map_err(io_err)? {
        match TcpStream::connect_timeout(&addr, FETCH_TIMEOUT) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(FETCH_TIMEOUT))
                    .map_err(io_err)?;
                stream
                    .set_write_timeout(Some(FETCH_TIMEOUT))
                    .map_err(io_err)?;
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(io_err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "host did not resolve")
    })))
}

/// Open a CONNECT tunnel through `proxy` to host:port.
fn proxy_tunnel(proxy: &Proxy, host: &str, port: u16) -> FetchResult<TcpStream> {
    let mut stream = tcp_connect(&proxy.host, proxy.port)?;
    let mut request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let Some(auth) = &proxy.authorization {
        request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).map_err(io_err)?;
    // Byte-wise header read so no TLS bytes are swallowed.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).map_err(io_err)? == 0 || head.len() > 16384 {
            return Err(FetchError::Io("proxy closed during CONNECT".into()));
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    if !head.contains(" 200 ") && !head.contains(" 200\r") {
        let status = head.lines().next().unwrap_or("").to_string();
        return Err(FetchError::Io(format!("proxy refused CONNECT: {status}")));
    }
    Ok(stream)
}

fn fetch_http(
    url: &str,
    kind: FetchKind,
    request: &HttpRequest,
    ctx: &RequestContext,
) -> FetchResult<Fetched> {
    let scheme = url.split("://").next().unwrap_or("http");
    let host = parse_absolute(url).map(|u| u.host).unwrap_or_default();
    let proxy = proxy_from_env(scheme, &host);
    fetch_http_via_ctx(url, 0, proxy.as_ref(), kind, request, ctx)
}

/// Test-facing wrapper (proxy tests): plain navigation GET.
#[cfg(test)]
fn fetch_http_via(
    url: &str,
    redirects: usize,
    proxy: Option<&Proxy>,
    kind: FetchKind,
) -> FetchResult<Fetched> {
    fetch_http_via_ctx(
        url,
        redirects,
        proxy,
        kind,
        &HttpRequest::get(),
        &RequestContext::navigation(),
    )
}

/// Build a `Fetched` from response parts. `body` must already be
/// content-encoding-decoded.
fn fetched_from_parts(
    url: &str,
    status: u16,
    status_text: &str,
    headers: &[(String, String)],
    body: &[u8],
    kind: FetchKind,
    from_cache: bool,
) -> FetchResult<Fetched> {
    let content_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    let mime = content_type.split(';').next().unwrap_or("").trim();
    let is_html = match mime {
        "text/html" | "application/xhtml+xml" => kind == FetchKind::Document,
        "text/plain" => false,
        "" => kind == FetchKind::Document && sniff_html(body),
        other
            if kind == FetchKind::Subresource
                && (other.starts_with("text/")
                    || matches!(
                        other,
                        "application/javascript" | "application/ecmascript" | "application/json"
                    )) =>
        {
            false
        }
        other if kind == FetchKind::Binary && (is_binary_mime(other) || other.is_empty()) => false,
        _ if kind == FetchKind::FetchApi => false,
        // Document navigations accept any type: the shell
        // renders what it can and downloads the rest.
        _ if kind == FetchKind::Document => false,
        other => {
            return Err(FetchError::Unsupported(format!(
                "content type {other} cannot be loaded as a subresource"
            )))
        }
    };
    let textual = matches!(
        mime,
        "" | "text/html" | "application/xhtml+xml" | "text/plain" | "text/markdown"
    ) || mime.starts_with("text/");
    // Document bytes are the download payload: textual
    // downloads (text/csv, text/plain attachment, ...) get
    // the same 32 MiB cap as binary ones. Only the rendered
    // text view caps at the 2 MiB page limit, reported
    // separately as body_truncated so a 3 MiB text download
    // is saved whole instead of failing with a wrong
    // "larger than 32 MiB" error.
    let cap = match kind {
        FetchKind::Binary => MAX_IMAGE_BYTES,
        FetchKind::Document => MAX_DOWNLOAD_BYTES,
        _ => MAX_BODY_BYTES,
    };
    let truncated = body.len() > cap;
    let body_bytes = &body[..body.len().min(cap)];
    let body_truncated = kind == FetchKind::Document && textual && body.len() > MAX_BODY_BYTES;
    let render_bytes = &body_bytes[..body_bytes.len().min(MAX_BODY_BYTES)];
    Ok(Fetched {
        final_url: url.to_string(),
        status,
        content_type: if mime.is_empty() {
            "text/html".into()
        } else {
            mime.to_string()
        },
        body: if kind == FetchKind::Binary || (kind == FetchKind::Document && !textual) {
            String::new()
        } else {
            decode_body(render_bytes, charset_of(&content_type))
        },
        bytes: body_bytes.to_vec(),
        is_html,
        headers: headers.to_vec(),
        status_text: if status_text.is_empty() {
            status_text_for(status).to_string()
        } else {
            status_text.to_string()
        },
        truncated,
        body_truncated,
        from_cache,
    })
}

/// Custom request headers that may go on the wire. Forbidden
/// (fetch spec): hop-by-hop and identity headers a page must
/// not forge -- Host/Content-Length/Connection/Cookie/
/// User-Agent/Origin/Referer/Proxy-*/Sec-*/Content-Type (the
/// typed `content_type` field owns that one). Names must be
/// HTTP tokens; values with CR/LF/NUL are dropped whole rather
/// than escaped, so header injection cannot split the request.
fn sanitized_custom_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    const FORBIDDEN: &[&str] = &[
        "host",
        "content-length",
        "content-type",
        "connection",
        "cookie",
        "cookie2",
        "user-agent",
        "origin",
        "referer",
        "accept-encoding",
        "accept-language",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "via",
        "date",
        "expect",
        "keep-alive",
    ];
    let mut out: Vec<(String, String)> = Vec::new();
    for (name, value) in headers {
        let lower = name.trim().to_ascii_lowercase();
        let token = !lower.is_empty()
            && lower.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            });
        if !token
            || FORBIDDEN.contains(&lower.as_str())
            || lower.starts_with("proxy-")
            || lower.starts_with("sec-")
            || value.contains(['\r', '\n', '\0'])
        {
            continue;
        }
        // Later duplicates replace earlier ones (Headers.set
        // semantics already combined appends upstream).
        out.retain(|(k, _)| !k.eq_ignore_ascii_case(&lower));
        out.push((name.trim().to_string(), value.trim().to_string()));
    }
    out
}

/// Follow one redirect hop to `location` (raw header value or
/// cached `Location`), applying every guard a network hop gets:
/// resolution, HSTS upgrade before downgrade refusal, blocked
/// schemes, private-address refusal, fragment inheritance,
/// method rewriting and cross-origin credential stripping.
/// Shared by network, fresh-cache, and 304-revalidated
/// redirects so a cached 301 can never bypass a guard.
#[allow(clippy::too_many_arguments)]
fn follow_redirect(
    current_url: &str,
    status: u16,
    location: &str,
    redirects: usize,
    proxy: Option<&Proxy>,
    kind: FetchKind,
    request: &HttpRequest,
    ctx: &RequestContext,
) -> FetchResult<Fetched> {
    let next = resolve_url(current_url, location)
        .ok_or_else(|| FetchError::Unsupported("bad redirect location".into()))?;
    // HSTS rewrite before downgrade/private refusal: a redirect
    // to http on a pinned host goes to https, it is not a
    // downgrade to refuse.
    let next = hsts_upgraded_url(&next);
    let next = inherit_fragment(current_url, &next);
    if is_blocked_link(&next) {
        return Err(FetchError::Unsupported(
            "redirect to a blocked scheme was refused".into(),
        ));
    }
    if let Some(refusal) = redirect_refusal(current_url, &next) {
        return Err(FetchError::Unsupported(refusal));
    }
    let cross_origin = match (parse_absolute(current_url), parse_absolute(&next)) {
        (Some(a), Some(b)) => !same_origin(&a, &b),
        _ => true,
    };
    let next_request = redirect_next_request(status, request, cross_origin);
    fetch_http_via_ctx(&next, redirects + 1, proxy, kind, &next_request, ctx)
}

/// Turn a cache entry (fresh, or refreshed by a 304) into this
/// request's result, with the same semantics a network response
/// would have: a stored redirect is followed (or refused /
/// returned per redirect mode), and a stored non-2xx fails
/// subresource/binary loads while documents render it.
#[allow(clippy::too_many_arguments)]
fn cached_entry_result(
    url: &str,
    entry: crate::netstate::CacheEntry,
    redirects: usize,
    proxy: Option<&Proxy>,
    kind: FetchKind,
    request: &HttpRequest,
    ctx: &RequestContext,
) -> FetchResult<Fetched> {
    if is_redirect_status(entry.status) {
        if let Some(location) = entry.header("location").map(|v| v.to_string()) {
            match request.redirect {
                RedirectMode::Error => {
                    return Err(FetchError::Unsupported(format!(
                        "redirect ({}) refused by redirect: error",
                        entry.status
                    )));
                }
                RedirectMode::Follow => {
                    return follow_redirect(
                        url,
                        entry.status,
                        &location,
                        redirects,
                        proxy,
                        kind,
                        request,
                        ctx,
                    );
                }
                RedirectMode::Manual => {}
            }
        }
    }
    if !(200..300).contains(&entry.status)
        && kind != FetchKind::FetchApi
        && kind != FetchKind::Document
    {
        return Err(FetchError::Http {
            status: entry.status,
            reason: status_text_for(entry.status).to_string(),
        });
    }
    fetched_from_parts(
        url,
        entry.status,
        "",
        &entry.headers,
        &entry.body,
        kind,
        true,
    )
}

/// RFC 9111 4.4: a non-error response to an unsafe method
/// invalidates the target URI, plus any same-origin
/// `Location` / `Content-Location` URI in the response (the
/// POST -> 303 -> /home shape must not serve a stale /home).
fn invalidate_unsafe_response(url: &str, headers: &[(String, String)]) {
    let mut state = lock_net();
    state.cache.invalidate(url);
    let Some(current) = parse_absolute(url) else {
        return;
    };
    for name in ["location", "content-location"] {
        if let Some(value) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
        {
            if let Some(target) = resolve_url(url, value) {
                if let Some(parsed) = parse_absolute(&target) {
                    if same_origin(&current, &parsed) {
                        state.cache.invalidate(&target);
                    }
                }
            }
        }
    }
}

/// Content-Encoding: gzip/deflate decoded by the own inflate
/// (stacked encodings unwound in reverse order, output capped).
fn decode_response_body(response: &HttpResponse) -> FetchResult<Vec<u8>> {
    let mut body = response.body.clone();
    if let Some(enc) = response.header("content-encoding") {
        let encodings: Vec<&str> = enc.split(',').map(|e| e.trim()).collect();
        for encoding in encodings.iter().rev() {
            body = crate::gzip::decode_content_encoding(encoding, &body, MAX_DOWNLOAD_BYTES)
                .map_err(FetchError::Unsupported)?;
        }
    }
    Ok(body)
}

fn fetch_http_via_ctx(
    url: &str,
    redirects: usize,
    proxy: Option<&Proxy>,
    kind: FetchKind,
    request: &HttpRequest,
    ctx: &RequestContext,
) -> FetchResult<Fetched> {
    if redirects > MAX_REDIRECTS {
        return Err(FetchError::Unsupported("too many redirects".into()));
    }
    // HSTS rewrite per hop: a redirect to http on a pinned
    // host is upgraded before the request is built (the
    // first hop was already rewritten in fetch_kind; this
    // covers redirect targets, which recurse directly here).
    let upgraded;
    let url = match hsts_upgrade(url) {
        Some(u) => {
            upgraded = u;
            upgraded.as_str()
        }
        None => url,
    };
    let parsed = parse_absolute(url)
        .ok_or_else(|| FetchError::Unsupported(format!("not a valid URL: {url}")))?;
    let secure = parsed.scheme == "https";
    let port = parsed.port.unwrap_or(if secure { 443 } else { 80 });
    let now = crate::netstate::now_unix();
    if ctx.require_public {
        // Every hop, not just the first: a redirect target
        // was already literal-checked by redirect_refusal,
        // this catches a public name resolving private
        // (rebinding). With a proxy the proxy resolves, so
        // only the literal guard applies. The check and the
        // connect resolve separately (TOCTOU window noted in
        // TESTING_BACKLOG); TLS hostname verification still
        // applies on https hops.
        if host_address_space(&parsed.host) != AddressSpace::Public {
            return Err(FetchError::Unsupported(format!(
                "download refused: {} is not a public host",
                parsed.host
            )));
        }
        if proxy.is_none() {
            if let Ok(addrs) = (parsed.host.as_str(), port).to_socket_addrs() {
                for addr in addrs {
                    if ip_space(addr.ip()) != AddressSpace::Public {
                        return Err(FetchError::Unsupported(format!(
                            "download refused: {} resolves to a non-public address",
                            parsed.host
                        )));
                    }
                }
            }
        }
    }

    // HTTP cache decision (netstate::HttpCache::decide):
    // fresh entries never touch the network, stale ones
    // revalidate with their validators, RFC 5861 stale
    // windows and fetch() cache modes / request directives
    // are all honored there. Ranged GETs bypass reuse
    // (Leap-19: a fresh full-body hit is not a 206, and
    // validators must not fight If-Range), as do requests
    // carrying their own conditionals or a body. Authorized
    // requests only reuse section 3.5-marked responses.
    let authorized = request_has_authorization(request);
    let directives = crate::netstate::RequestCacheDirectives::parse(&request.headers);
    let may_store = request.cache != crate::netstate::CacheMode::NoStore && !directives.no_store;
    let has_conditional = request.headers.iter().any(|(name, _)| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "if-none-match" | "if-modified-since" | "if-match" | "if-unmodified-since"
        )
    });
    let cache_eligible = request.is_get_or_head()
        && request.body.is_empty()
        && !request.has_range()
        && !has_conditional;
    // Effective request headers as they will go on the wire
    // (defaults + sanitized custom), computed before the cache
    // decision so multi-variant `Vary` selection and storage
    // key on the real selecting values (Accept by kind,
    // Accept-Language, Origin/Referer, custom fields).
    // Credentials never enter the cache layer: Cookie is not
    // computed here and Authorization is filtered out, matching
    // netstate's refusal to key variants by either.
    let host_header = match parsed.port {
        Some(p) => format!("{}:{p}", parsed.host),
        None => parsed.host.clone(),
    };
    let accept = match kind {
        FetchKind::Document => "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1",
        FetchKind::Subresource => "text/css,text/javascript,application/javascript,application/json,text/plain;q=0.9,*/*;q=0.1",
        FetchKind::Binary => "image/png,image/jpeg,image/gif,image/webp,image/bmp,image/svg+xml,font/woff,font/woff2,font/ttf,font/otf,application/octet-stream;q=0.5,*/*;q=0.1",
        FetchKind::FetchApi => "*/*",
    };
    let custom = sanitized_custom_headers(&request.headers);
    let origin_value = request
        .origin
        .as_ref()
        .filter(|origin| !origin.contains(['\r', '\n', '\0', ' ']));
    let referrer_value = {
        let referrer_source = match &request.referrer_url {
            Some(explicit) if explicit.is_empty() => None,
            Some(explicit) => Some(explicit.as_str()),
            None => ctx.referrer_url.as_deref().or(ctx.client_url.as_deref()),
        };
        let policy = request.referrer_policy.unwrap_or(ctx.referrer_policy);
        referrer_source.and_then(|source| referrer_header(policy, source, url))
    };
    let effective_headers: Vec<(String, String)> = {
        let mut out: Vec<(String, String)> = vec![
            ("Host".into(), host_header.clone()),
            (
                "User-Agent".into(),
                "CrabbyBrowser/0.1 (pure Rust engine; JS subset)".into(),
            ),
        ];
        if !custom.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
            out.push(("Accept".into(), accept.into()));
        }
        out.push(("Accept-Encoding".into(), "gzip, deflate".into()));
        out.push(("Accept-Language".into(), "en".into()));
        if let Some(origin) = origin_value {
            out.push(("Origin".into(), origin.clone()));
        }
        if let Some(referrer) = &referrer_value {
            out.push(("Referer".into(), referrer.clone()));
        }
        for (name, value) in &custom {
            if name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("proxy-authorization")
                || name.eq_ignore_ascii_case("cookie")
            {
                continue;
            }
            out.push((name.clone(), value.clone()));
        }
        out
    };
    let mut stale_entry: Option<crate::netstate::CacheEntry> = None;
    if cache_eligible {
        use crate::netstate::CacheDecision;
        let decision = lock_net().cache.decide_for_request(
            url,
            now,
            request.cache,
            &directives,
            authorized,
            &effective_headers,
        );
        match decision {
            CacheDecision::Serve {
                entry,
                stale,
                revalidate_after,
            } => {
                let mut warning_failed = false;
                if revalidate_after {
                    // stale-while-revalidate: the caller gets
                    // the stale body; revalidate synchronously
                    // (fetch is synchronous; no background
                    // thread) so the next request is fresh.
                    // Reload mode cannot recurse into SWR.
                    let mut revalidate = request.clone();
                    revalidate.cache = crate::netstate::CacheMode::Reload;
                    revalidate.headers.retain(|(name, _)| {
                        !name.eq_ignore_ascii_case("cache-control")
                            && !name.eq_ignore_ascii_case("pragma")
                    });
                    warning_failed =
                        fetch_http_via_ctx(url, redirects, proxy, kind, &revalidate, ctx).is_err();
                }
                // A cached https response's STS header still
                // counts (browsers process it from cache);
                // observe_response itself refuses non-https.
                {
                    let mut state = lock_net();
                    if state.hsts.observe_response(url, &entry.headers, now) {
                        state.save_hsts();
                    }
                }
                let entry = if stale {
                    entry.with_stale_warning(warning_failed)
                } else {
                    entry
                };
                let entry = if request.is_get() {
                    entry
                } else {
                    // HEAD from cache: headers only, no body.
                    let mut head = entry;
                    head.body = Vec::new();
                    head
                };
                return cached_entry_result(url, entry, redirects, proxy, kind, request, ctx);
            }
            CacheDecision::Revalidate { entry } => stale_entry = Some(entry),
            CacheDecision::Network { stale_fallback } => stale_entry = stale_fallback,
            CacheDecision::OnlyIfCachedMiss => {
                return Err(FetchError::Unsupported(
                    "only-if-cached: no cached response for this URL".into(),
                ));
            }
        }
    }
    // stale-if-error rescue for the network attempt below.
    let stale_rescue = |status: Option<u16>| -> Option<crate::netstate::CacheEntry> {
        stale_entry
            .as_ref()
            .filter(|e| e.stale_if_error_applies(now, status))
            .cloned()
            .map(|e| {
                let mut e = e.with_stale_warning(true);
                if !request.is_get() {
                    e.body = Vec::new(); // HEAD rescue: headers only
                }
                e
            })
    };

    let mut path = parsed.path.clone();
    if let Some(q) = &parsed.query {
        path.push('?');
        path.push_str(q);
    }
    let target = if !secure && proxy.is_some() {
        url.to_string() // absolute-form for HTTP proxies
    } else {
        path.clone()
    };
    let proxy_auth = match (secure, proxy) {
        (false, Some(p)) => p
            .authorization
            .as_ref()
            .map(|a| format!("Proxy-Authorization: {a}\r\n"))
            .unwrap_or_default(),
        _ => String::new(),
    };
    // Credentials mode: `omit` never sends cookies;
    // `same-origin` withholds them cross-origin (compared
    // against the client document, when known). Form posts
    // and navigations use the default and keep jar rules.
    let send_cookies = match request.credentials {
        CredentialsMode::Omit => false,
        CredentialsMode::Include => true,
        CredentialsMode::SameOrigin => match &ctx.client_url {
            Some(client) => !crate::web_security::is_cross_origin(client, url),
            None => true,
        },
    };
    let cookie_header = if !send_cookies {
        None
    } else {
        let state = lock_net();
        let cookie_ctx = state.context(
            ctx.top_level_host.clone(),
            ctx.top_level_scheme.clone(),
            ctx.top_level_navigation,
            request.is_safe_method(),
        );
        state.cookies.cookie_header(url, &cookie_ctx, now)
    };
    let mut head = format!(
        "{} {target} HTTP/1.1\r\nHost: {host_header}\r\n{proxy_auth}\
         User-Agent: CrabbyBrowser/0.1 (pure Rust engine; JS subset)\r\n",
        request.method.to_ascii_uppercase()
    );
    if !custom.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept")) {
        head.push_str(&format!("Accept: {accept}\r\n"));
    }
    head.push_str("Accept-Encoding: gzip, deflate\r\nAccept-Language: en\r\n");
    if let Some(origin) = origin_value {
        // Origin values are engine-serialized; still refuse
        // anything that could split the request head (checked
        // when origin_value was computed above).
        head.push_str(&format!("Origin: {origin}\r\n"));
    }
    // Referer: explicit request referrer (fetch() init /
    // form document) wins, else the context's client or
    // navigation initiator. An explicit empty referrer
    // suppresses the header. Policy is re-evaluated against
    // this hop's URL, so a redirect that downgrades or
    // crosses origins trims/strips exactly as a fresh
    // request would. `Referer` stays a forbidden custom
    // header, so page script cannot forge it. (Computed
    // above as referrer_value, shared with Vary selection.)
    if let Some(value) = &referrer_value {
        head.push_str(&format!("Referer: {value}\r\n"));
    }
    for (name, value) in &custom {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(cookie) = &cookie_header {
        head.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    if let Some(stale) = &stale_entry {
        if let Some(etag) = &stale.etag {
            head.push_str(&format!("If-None-Match: {etag}\r\n"));
        }
        if let Some(lm) = &stale.last_modified {
            head.push_str(&format!("If-Modified-Since: {lm}\r\n"));
        }
    }
    if !request.is_get_or_head() || !request.body.is_empty() {
        if let Some(ct) = &request.content_type {
            head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut wire = head.into_bytes();
    wire.extend_from_slice(&request.body);

    let raw_result: FetchResult<Vec<u8>> = (|| {
        if secure {
            // Existing foundation TLS 1.3 client: system roots,
            // hostname verification, ALPN http/1.1. No downgrade.
            let roots = foundation::tls_client::RootStore::system_cached()
                .map_err(|e| FetchError::Tls(e.to_string()))?;
            let mut config = foundation::tls_client::TlsConnectConfig::new(roots);
            config.timeout = Some(FETCH_TIMEOUT);
            let mut stream = match proxy {
                Some(proxy) => {
                    let tcp = proxy_tunnel(proxy, &parsed.host, port)?;
                    foundation::tls_client::TlsStream::connect_over(tcp, &parsed.host, &config)
                        .map_err(|e| FetchError::Tls(e.to_string()))?
                }
                None => foundation::tls_client::TlsStream::connect(&parsed.host, port, &config)
                    .map_err(|e| FetchError::Tls(e.to_string()))?,
            };
            stream.write_all(&wire).map_err(io_err)?;
            read_capped(&mut stream, kind)
        } else {
            let (connect_host, connect_port) = match proxy {
                Some(p) => (p.host.as_str(), p.port),
                None => (parsed.host.as_str(), port),
            };
            let mut stream = tcp_connect(connect_host, connect_port)?;
            stream.write_all(&wire).map_err(io_err)?;
            read_capped(&mut stream, kind)
        }
    })();
    let raw = match raw_result {
        Ok(raw) => raw,
        Err(e) => match stale_rescue(None) {
            Some(entry) => {
                return cached_entry_result(url, entry, redirects, proxy, kind, request, ctx)
            }
            None => return Err(e),
        },
    };
    let response = match parse_http_response(&raw) {
        Ok(response) => response,
        Err(e) => match stale_rescue(None) {
            Some(entry) => {
                return cached_entry_result(url, entry, redirects, proxy, kind, request, ctx)
            }
            None => return Err(e),
        },
    };

    // HSTS is observed from every https response, redirects
    // included, before status handling (a login redirect
    // that pins the host counts). observe_response refuses
    // http responses, so a cleartext hop cannot pin/unpin.
    {
        let mut state = lock_net();
        if state.hsts.observe_response(url, &response.headers, now) {
            state.save_hsts();
        }
    }

    // Cookies are stored from every response, redirects included,
    // before any status handling (a login 302 sets the session).
    if send_cookies {
        let mut state = lock_net();
        let cookie_ctx = state.context(
            ctx.top_level_host.clone(),
            ctx.top_level_scheme.clone(),
            ctx.top_level_navigation,
            request.is_safe_method(),
        );
        let mut stored_any = false;
        for (name, value) in &response.headers {
            if name.eq_ignore_ascii_case("set-cookie") {
                stored_any |= state
                    .cookies
                    .store_from_header(url, value, &cookie_ctx, now);
            }
        }
        if stored_any {
            state.save_cookies();
        }
    }

    // stale-if-error: a 500/502/503/504 answer is replaced by
    // the stale entry inside its window (cookies/HSTS above
    // still processed, as browsers do). The error response is
    // not stored over the entry it failed to replace.
    if let Some(entry) = stale_rescue(Some(response.status)) {
        return cached_entry_result(url, entry, redirects, proxy, kind, request, ctx);
    }

    if response.status == 304 && stale_entry.is_some() {
        if let Some(entry) = lock_net().cache.revalidated_for_request(
            url,
            &response.headers,
            now,
            &effective_headers,
        ) {
            let entry = if request.is_get() {
                entry
            } else {
                let mut head = entry;
                head.body = Vec::new();
                head
            };
            return cached_entry_result(url, entry, redirects, proxy, kind, request, ctx);
        }
        return Err(FetchError::Http {
            status: 304,
            reason: "Not Modified (no cached entry to reuse)".into(),
        });
    }

    if is_redirect_status(response.status) && response.header("location").is_some() {
        // A non-error unsafe-method response invalidates its
        // target (and same-origin Location/Content-Location)
        // even when the redirect is then followed -- the old
        // code returned into the next hop before invalidation,
        // so POST -> 303 never invalidated anything.
        if !request.is_get_or_head() {
            invalidate_unsafe_response(url, &response.headers);
        }
        match request.redirect {
            RedirectMode::Error => {
                return Err(FetchError::Unsupported(format!(
                    "redirect ({}) refused by redirect: error",
                    response.status
                )));
            }
            RedirectMode::Follow => {
                // Permanent redirects are cacheable: store
                // before following so the next navigation skips
                // this hop entirely (netstate decides freshness;
                // temporary 302/303/307 are refused there).
                if request.is_get()
                    && may_store
                    && !request.has_range()
                    && !has_conditional
                    && crate::netstate::cacheable_status(response.status)
                {
                    if let Ok(decoded) = decode_response_body(&response) {
                        if decoded.len() <= MAX_BODY_BYTES {
                            lock_net().cache.store_for_request(
                                url,
                                response.status,
                                &response.headers,
                                &decoded,
                                now,
                                authorized,
                                &effective_headers,
                            );
                        }
                    }
                }
                let location = response.header("location").unwrap_or_default().to_string();
                return follow_redirect(
                    url,
                    response.status,
                    &location,
                    redirects,
                    proxy,
                    kind,
                    request,
                    ctx,
                );
            }
            RedirectMode::Manual => {}
        }
    }
    // Decode and cache/invalidate before the subresource
    // non-2xx refusal: an explicitly-fresh 404 is cacheable
    // even though this load fails, and the next load must
    // reproduce the failure from cache (cached_entry_result).
    let response_body = match decode_response_body(&response) {
        Ok(body) => body,
        Err(e) => match stale_rescue(None) {
            Some(entry) => {
                return cached_entry_result(url, entry, redirects, proxy, kind, request, ctx)
            }
            None => return Err(e),
        },
    };
    if request.method.eq_ignore_ascii_case("HEAD") && may_store && !authorized {
        // HEAD updates/removes the stored GET entry; it never
        // creates one (no body to serve later).
        lock_net().cache.head_update_for_request(
            url,
            response.status,
            &response.headers,
            now,
            &effective_headers,
        );
    }
    if request.is_get()
        && may_store
        && !request.has_range()
        && !has_conditional
        && crate::netstate::cacheable_status(response.status)
        && response_body.len() <= MAX_BODY_BYTES
    {
        // Store the decoded body; netstate strips Set-Cookie and
        // Content-Encoding so a cache hit never replays either.
        lock_net().cache.store_for_request(
            url,
            response.status,
            &response.headers,
            &response_body,
            now,
            authorized,
            &effective_headers,
        );
    } else if !request.is_get_or_head() && (200..400).contains(&response.status) {
        // Non-error unsafe method invalidates the target URI
        // (RFC 9111 4.4), including manual-redirect finals.
        invalidate_unsafe_response(url, &response.headers);
    }
    // Subresource loads fail on non-2xx; fetch() resolves with
    // the response (ok=false), per spec. Document navigations
    // render the server's error page body (404/500 HTML is a
    // real page in every browser); the shell labels the status.
    // A bodyless error still becomes the shell's error card via
    // the status it sees on the Fetched.
    if !(200..300).contains(&response.status)
        && kind != FetchKind::FetchApi
        && kind != FetchKind::Document
    {
        return Err(FetchError::Http {
            status: response.status,
            reason: response.reason.clone(),
        });
    }
    fetched_from_parts(
        url,
        response.status,
        &response.reason,
        &response.headers,
        &response_body,
        kind,
        false,
    )
}

fn read_capped(stream: &mut dyn Read, kind: FetchKind) -> FetchResult<Vec<u8>> {
    let cap = match kind {
        FetchKind::Binary => MAX_IMAGE_BYTES,
        FetchKind::Document => MAX_DOWNLOAD_BYTES,
        _ => MAX_BODY_BYTES,
    };
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        // Stop as soon as the response is complete per its
        // framing, instead of waiting for EOF: keep-alive servers
        // may hold the socket open despite Connection: close.
        if response_complete(&raw) {
            break;
        }
        let n = stream.read(&mut buf).map_err(io_err)?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > cap + 256 * 1024 {
            break;
        }
    }
    Ok(raw)
}

/// Is `raw` a complete HTTP response (headers plus a body that
/// satisfies Content-Length or the chunked terminator)?
fn response_complete(raw: &[u8]) -> bool {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let body_len = raw.len() - (split + 4);
    if head.contains("transfer-encoding:") && head.contains("chunked") {
        // Terminal chunk, with or without trailers.
        let body = &raw[split + 4..];
        return body.ends_with(b"\r\n0\r\n\r\n")
            || body.starts_with(b"0\r\n\r\n")
            || body.windows(5).any(|w| w == b"\r\n0\r\n") && body.ends_with(b"\r\n\r\n");
    }
    for line in head.lines() {
        if let Some(value) = line.strip_prefix("content-length:") {
            if let Ok(len) = value.trim().parse::<usize>() {
                return body_len >= len;
            }
        }
    }
    // No framing headers: only EOF completes the response,
    // except bodyless statuses.
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    status == 204 || status == 304 || (100..200).contains(&status)
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub fn parse_http_response(raw: &[u8]) -> FetchResult<HttpResponse> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| FetchError::Io("malformed HTTP response (no header end)".into()))?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| FetchError::Io(format!("bad HTTP status line: {status_line:?}")))?;
    let reason = parts.next().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_string(), value.trim().to_string()))
        })
        .collect();
    let mut body = raw[split + 4..].to_vec();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    if header("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        body = decode_chunked(&body)?;
    } else if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        body.truncate(len);
    }
    Ok(HttpResponse {
        status,
        reason,
        headers,
        body,
    })
}

pub fn decode_chunked(data: &[u8]) -> FetchResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = data[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| FetchError::Io("truncated chunk header".into()))?;
        let line = String::from_utf8_lossy(&data[pos..pos + line_end]).into_owned();
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| FetchError::Io(format!("bad chunk size: {line}")))?;
        pos += line_end + 2;
        if size == 0 {
            break;
        }
        if pos + size > data.len() {
            return Err(FetchError::Io("truncated chunk body".into()));
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2; // body + CRLF
        if pos > data.len() {
            break;
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const ARTICLE: &str = include_str!("../tests/fixtures/article.html");
    const MALFORMED: &str = include_str!("../tests/fixtures/malformed.html");

    /// Accept with a deadline. The HTTPS tests' client may error
    /// before connecting (no system CA bundle on Windows / in the
    /// Nix sandbox), so a blocking accept() + join() would hang
    /// the whole suite there.
    fn accept_timeout(listener: &TcpListener) -> Option<TcpStream> {
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    return Some(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        }
    }

    fn laid_out(html: &str, base: &str) -> (Document, Layout) {
        let doc = parse_html(html, base);
        let layout = layout_document(&doc, 900.0, 1.0, &approx_measure);
        (doc, layout)
    }

    #[test]
    fn parses_dom_title_entities_and_notes() {
        let doc = parse_html(ARTICLE, "https://example.com/news/tide.html");
        assert_eq!(doc.title, "Tide Pools & Crabs");
        assert_eq!(doc.script_count, 1);
        assert_eq!(doc.image_count, 1);
        assert!(doc.notes.iter().any(|n| n.contains("script")));
        assert!(doc.notes.iter().any(|n| n.contains("stylesheet")));
        assert!(doc.notes.iter().any(|n| n.contains("image")));
        assert!(doc.plain_text().contains("determined tenant"));
        assert!(!doc.plain_text().contains("trackEverything"));
    }

    #[test]
    fn malformed_html_recovers() {
        let (doc, layout) = laid_out(MALFORMED, "file:///tmp/malformed.html");
        assert_eq!(doc.title, "Broken <Page>");
        let text = layout.text_runs().join(" ");
        assert!(text.contains("Still renders"), "{text}");
        assert!(text.contains("First paragraph"), "{text}");
        assert!(text.contains("three"), "{text}");
        assert!(text.contains("unclosed"), "{text}");
        assert_eq!(
            doc.links(),
            vec![(
                "bare-attribute link".to_string(),
                "file:///tmp/next.html".to_string()
            )]
        );
    }

    #[test]
    fn css_cascade_specificity_and_display_none() {
        let html = r#"<html><head><style>
            p { color: red; font-size: 14px; }
            .big { font-size: 22px; }
            #hero { color: blue; }
            div p { color: green; }
            .gone { display: none; }
            </style></head><body><div>
            <p id="hero" class="big">Hero text</p>
            <p class="gone">Invisible text</p>
            </div></body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let hero = layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Text {
                    text, size, color, ..
                } if text == "Hero" => Some((*size, *color)),
                _ => None,
            })
            .expect("hero run");
        assert_eq!(hero.0, 22.0, "class beats tag for font-size");
        assert_eq!(hero.1, CssColor::rgb(0, 0, 255), "id beats descendant");
        assert!(!layout.text_runs().join(" ").contains("Invisible"));
    }

    #[test]
    fn layout_wraps_links_and_boxes() {
        let (doc, layout) = laid_out(ARTICLE, "https://example.com/news/tide.html");
        assert!(layout.height > 400.0, "height {}", layout.height);
        assert_eq!(layout.background, Some(CssColor::rgb(0xfd, 0xfa, 0xf3)));
        // Card background + note background + image placeholder.
        let fills = layout
            .items
            .iter()
            .filter(|p| matches!(p, Paint::Fill { .. }))
            .count();
        assert!(fills >= 3, "fills {fills}");
        let text = layout.text_runs().join(" ");
        // Unloaded image: Paint::Image placeholder carrying alt.
        assert!(
            layout.items.iter().any(|p| matches!(
                p,
                Paint::Image { alt, image: None, .. } if alt.contains("shore crab")
            )),
            "image placeholder missing"
        );
        assert!(!text.contains("You should not see"), "{text}");
        // Relative and absolute links resolve and hit-test.
        let urls: Vec<&str> = layout.links.iter().map(|l| l.url.as_str()).collect();
        assert!(
            urls.contains(&"https://example.com/news/guide.html"),
            "{urls:?}"
        );
        assert!(urls.contains(&"https://example.com/report"), "{urls:?}");
        assert!(urls.contains(&"https://example.com/about"), "{urls:?}");
        let hit = layout.links.first().unwrap();
        assert_eq!(
            layout.link_at(hit.x + 1.0, hit.y + 1.0),
            Some(hit.url.as_str())
        );
        assert_eq!(layout.link_at(-5.0, -5.0), None);
        // Reader fallback drops nav, keeps article paragraphs.
        let reader = doc.reader_paragraphs().join("\n");
        assert!(reader.contains("quiet winter"), "{reader}");
        assert!(!reader.contains("Home About"), "{reader}");
        assert!(!reader.contains("You should not see"), "{reader}");
        // #note background: rgb() with spaces in `background:` shorthand.
        assert!(layout.items.iter().any(|p| matches!(
            p,
            Paint::Fill { color, .. } if *color == CssColor::rgb(255, 243, 214)
        )));
    }

    #[test]
    fn inline_style_and_colors() {
        assert_eq!(CssColor::parse("#f60"), Some(CssColor::rgb(255, 102, 0)));
        assert_eq!(
            CssColor::parse("rgba(10, 20, 30, 0.5)"),
            Some(CssColor {
                r: 10,
                g: 20,
                b: 30,
                a: 128
            })
        );
        assert_eq!(CssColor::parse("navy"), Some(CssColor::rgb(0, 0, 128)));
        assert_eq!(CssColor::parse("not-a-color"), None);
        // Modern space syntax, with and without slash alpha.
        assert_eq!(
            CssColor::parse("rgb(46 158 91)"),
            Some(CssColor::rgb(46, 158, 91))
        );
        assert_eq!(
            CssColor::parse("rgb(120 60 180 / 70%)"),
            Some(CssColor {
                r: 120,
                g: 60,
                b: 180,
                a: 179
            })
        );
        assert_eq!(
            CssColor::parse("rgb(100% 0% 50%)"),
            Some(CssColor::rgb(255, 0, 128))
        );
        // hsl()/hsla(), comma and space forms, hue units and wrap.
        assert_eq!(
            CssColor::parse("hsl(0, 100%, 50%)"),
            Some(CssColor::rgb(255, 0, 0))
        );
        assert_eq!(
            CssColor::parse("hsl(120 100% 25%)"),
            Some(CssColor::rgb(0, 128, 0))
        );
        assert_eq!(
            CssColor::parse("hsla(240, 100%, 50%, 0.5)"),
            Some(CssColor {
                r: 0,
                g: 0,
                b: 255,
                a: 128
            })
        );
        assert_eq!(
            CssColor::parse("hsl(0.5turn 100% 50%)"),
            Some(CssColor::rgb(0, 255, 255))
        );
        assert_eq!(
            CssColor::parse("hsl(-120 100% 50%)"),
            CssColor::parse("hsl(240 100% 50%)")
        );
        assert_eq!(
            CssColor::parse("hsl(480 100% 50%)"),
            CssColor::parse("hsl(120 100% 50%)")
        );
        // hwb(): pure hue, whiteness/blackness mix, and the gray
        // rule when w + b >= 100% (60/120 = 50% gray -> 128).
        assert_eq!(
            CssColor::parse("hwb(30 0% 0%)"),
            Some(CssColor::rgb(255, 128, 0))
        );
        assert_eq!(
            CssColor::parse("hwb(0 50% 0%)"),
            Some(CssColor::rgb(255, 128, 128))
        );
        assert_eq!(
            CssColor::parse("hwb(200 60% 60%)"),
            Some(CssColor::rgb(128, 128, 128))
        );
        // `none` components read as zero.
        assert_eq!(
            CssColor::parse("hsl(none none none)"),
            Some(CssColor::rgb(0, 0, 0))
        );
        // Invalid forms stay invalid: bare-number saturation,
        // mixed comma/slash syntax, wrong component counts.
        assert_eq!(CssColor::parse("hsl(0, 100, 50)"), None);
        assert_eq!(CssColor::parse("rgb(10, 20, 30 / 0.5)"), None);
        assert_eq!(CssColor::parse("rgb(10 20)"), None);
        assert_eq!(CssColor::parse("rgb(10 20 30 40)"), None);
        assert_eq!(CssColor::parse("hwb(30, 0%, 0%)"), None);
        let (_d, layout) = laid_out(
            r#"<body><p style="color: #123456; font-size: 20px; text-align: center">Centered</p></body>"#,
            "https://example.com/",
        );
        let run = layout.items.iter().find_map(|p| match p {
            Paint::Text {
                text,
                x,
                size,
                color,
                ..
            } if text == "Centered" => Some((*x, *size, *color)),
            _ => None,
        });
        let (x, size, color) = run.expect("centered run");
        assert_eq!(size, 20.0);
        assert_eq!(color, CssColor::rgb(0x12, 0x34, 0x56));
        assert!(x > 300.0, "centered x {x}");
    }

    #[test]
    fn resolve_url_cases() {
        let base = "https://example.com/a/b/page.html?q=1";
        assert_eq!(
            resolve_url(base, "next.html").as_deref(),
            Some("https://example.com/a/b/next.html")
        );
        assert_eq!(
            resolve_url(base, "../up.html").as_deref(),
            Some("https://example.com/a/up.html")
        );
        assert_eq!(
            resolve_url(base, "/root").as_deref(),
            Some("https://example.com/root")
        );
        assert_eq!(
            resolve_url(base, "//cdn.example.com/x").as_deref(),
            Some("https://cdn.example.com/x")
        );
        assert_eq!(
            resolve_url(base, "#frag").as_deref(),
            Some("https://example.com/a/b/page.html?q=1#frag")
        );
        assert_eq!(resolve_url(base, "javascript:alert(1)"), None);
        assert_eq!(resolve_url(base, "mailto:a@example.com"), None);
        assert!(is_blocked_link("data:text/html,hi"));
        assert!(!is_blocked_link("https://example.com/"));
    }

    #[test]
    fn host_address_space_hostile_spellings() {
        for host in [
            "localhost",
            "app.localhost",
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "0.0.0.0",
            "::1",
            "::ffff:127.0.0.1",
            "",
        ] {
            assert_eq!(host_address_space(host), AddressSpace::Loopback, "{host}");
        }
        for host in [
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "printer.local",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(host_address_space(host), AddressSpace::Private, "{host}");
        }
        for host in ["example.com", "8.8.8.8", "2606:4700:4700::1111"] {
            assert_eq!(host_address_space(host), AddressSpace::Public, "{host}");
        }
    }

    #[test]
    fn download_url_validation_refuses_local_and_private() {
        for url in [
            "file:///home/user/.ssh/id_rsa",
            "FILE:///etc/passwd",
            "data:text/plain,hello",
            "javascript:alert(1)",
            "http://127.0.0.1:8080/admin",
            "http://2130706433/admin",
            "http://0x7f000001/admin",
            "https://[::1]/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "https://localhost/",
            "https://user@127.0.0.1/",
        ] {
            assert!(validate_download_url(url).is_err(), "{url}");
            assert!(fetch_download(url).is_err(), "{url}");
        }
        assert_eq!(
            validate_download_url("https://example.com/report.pdf").unwrap(),
            "https://example.com/report.pdf"
        );
    }

    #[test]
    fn redirect_refusal_matrix() {
        // Public -> private/loopback (SSRF shape) refused,
        // however spelled.
        for next in [
            "http://127.0.0.1/admin",
            "https://169.254.169.254/latest/meta-data/",
            "https://192.168.1.1/",
            "https://2130706433/",
            "file:///etc/passwd",
            "data:text/html,hi",
        ] {
            assert!(
                redirect_refusal("https://example.com/dl", next).is_some(),
                "{next}"
            );
        }
        // https -> http downgrade refused even public->public.
        assert!(redirect_refusal("https://example.com/", "http://example.com/").is_some());
        // Private -> loopback refused; same-space and
        // less-private hops keep working (local dev).
        assert!(redirect_refusal("http://192.168.1.5/", "http://127.0.0.1/").is_some());
        assert!(
            redirect_refusal("http://127.0.0.1:3000/old", "http://127.0.0.1:3000/new").is_none()
        );
        assert!(redirect_refusal("https://example.com/a", "https://cdn.example.com/b").is_none());
        assert!(redirect_refusal("http://example.com/a", "https://example.com/b").is_none());
    }

    #[test]
    fn referer_header_sent_per_policy_and_suppressed_when_typed() {
        // Capture three requests: same-origin navigation
        // (full URL), no-referrer navigation (none), typed
        // navigation (none). Cross-origin origin-only is
        // covered by transport_security unit tests plus the
        // fetch() integration test in js.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..3 {
                let Some(mut stream) = accept_timeout(&listener) else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                requests.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = "<h1>ok</h1>";
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                         Cache-Control: no-store\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
            requests
        });
        let initiator = format!("http://127.0.0.1:{port}/from/page?x=1#frag");
        fetch_from(&format!("http://127.0.0.1:{port}/to"), &initiator).unwrap();
        fetch_from_with_policy(
            &format!("http://127.0.0.1:{port}/to2"),
            &initiator,
            ReferrerPolicy::NoReferrer,
        )
        .unwrap();
        fetch(&format!("http://127.0.0.1:{port}/typed")).unwrap();
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert!(
            requests[0].contains(&format!(
                "Referer: http://127.0.0.1:{port}/from/page?x=1\r\n"
            )),
            "{}",
            requests[0]
        );
        assert!(!requests[1].contains("Referer:"), "{}", requests[1]);
        assert!(!requests[2].contains("Referer:"), "{}", requests[2]);
    }

    #[test]
    fn meta_referrer_policy_and_header_override() {
        let mut doc = parse_html(
            "<html><head><meta name=\"referrer\" content=\"no-referrer\"></head>\
             <body>hi</body></html>",
            "https://example.com/",
        );
        assert_eq!(doc.referrer_policy, ReferrerPolicy::NoReferrer);
        doc.apply_response_security_headers(&[("Referrer-Policy".into(), "same-origin".into())]);
        assert_eq!(doc.referrer_policy, ReferrerPolicy::SameOrigin);
        // Unrecognized header value keeps the meta policy.
        let mut doc = parse_html(
            "<meta name=\"referrer\" content=\"origin\"><p>hi</p>",
            "https://example.com/",
        );
        doc.apply_response_security_headers(&[("Referrer-Policy".into(), "bogus".into())]);
        assert_eq!(doc.referrer_policy, ReferrerPolicy::Origin);
        // No meta/header: browser default.
        let doc = parse_html("<p>hi</p>", "https://example.com/");
        assert_eq!(
            doc.referrer_policy,
            ReferrerPolicy::StrictOriginWhenCrossOrigin
        );
    }

    #[test]
    fn hsts_pinned_host_upgrades_before_proxy_connect() {
        // Pin a unique host directly in the process store
        // (as an https response would), then prove an http
        // fetch is rewritten to https: through a proxy that
        // shows up as CONNECT host:443, never an absolute-form
        // http GET. Unpin afterwards so parallel tests and
        // later runs are unaffected.
        let host = "pinned-lane2-1041.example";
        {
            let mut state = lock_net();
            assert!(state.hsts.observe_response(
                &format!("https://{host}/"),
                &[(
                    "Strict-Transport-Security".into(),
                    "max-age=3600; includeSubDomains".into()
                )],
                crate::netstate::now_unix(),
            ));
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut first_line = String::new();
            if let Some(mut stream) = accept_timeout(&listener) {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                first_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                // Refuse the tunnel: the upgrade is proven by
                // the CONNECT line alone.
                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            }
            first_line
        });
        // The upgrade itself, independent of whether this host
        // can build a TLS client (no system CA bundle on
        // Windows: the fetch then errors before CONNECT, as in
        // https_via_proxy_connect_tunnel_then_tls).
        assert_eq!(
            hsts_upgraded_url(&format!("http://sub.{host}/page")),
            format!("https://sub.{host}/page")
        );
        let proxy = parse_proxy(&format!("http://127.0.0.1:{port}")).unwrap();
        let result = fetch_http_via(
            &format!("http://sub.{host}/page"),
            0,
            Some(&proxy),
            FetchKind::Document,
        );
        assert!(result.is_err(), "proxy refused the tunnel");
        let first_line = server.join().unwrap();
        if first_line.is_empty() {
            assert!(
                matches!(result, Err(FetchError::Tls(_))),
                "no CONNECT and not a pre-connect TLS failure: {result:?}"
            );
        } else {
            assert_eq!(first_line, format!("CONNECT sub.{host}:443 HTTP/1.1"));
        }
        // Unpin (max-age=0 from the host itself).
        let mut state = lock_net();
        state.hsts.observe_response(
            &format!("https://{host}/"),
            &[("Strict-Transport-Security".into(), "max-age=0".into())],
            crate::netstate::now_unix(),
        );
        assert!(!state.hsts.is_pinned(host, crate::netstate::now_unix()));
    }

    #[test]
    fn nosniff_stylesheet_blocked_and_css_allowed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let Some(mut stream) = accept_timeout(&listener) else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (mime, body) = if request.contains("/bad.css") {
                    ("text/plain", "h1 { color: red; }")
                } else {
                    ("text/css", "h1 { color: green; }")
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\n\
                         X-Content-Type-Options: nosniff\r\n\
                         Cache-Control: no-store\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let mut doc = parse_html(
            &format!(
                "<html><head>\
                 <link rel=\"stylesheet\" href=\"http://127.0.0.1:{port}/bad.css\">\
                 <link rel=\"stylesheet\" href=\"http://127.0.0.1:{port}/good.css\">\
                 </head><body><h1>hi</h1></body></html>"
            ),
            &format!("http://127.0.0.1:{port}/page.html"),
        );
        let (loaded, failed) = doc.load_external_stylesheets();
        assert_eq!((loaded, failed), (1, 1));
        server.join().unwrap();
    }

    #[test]
    fn public_page_cannot_load_private_or_file_subresources() {
        let err =
            fetch_subresource_from("http://127.0.0.1:9/x.js", "https://example.com/").unwrap_err();
        assert!(err.to_string().contains("refused"), "{err}");
        let err = fetch_subresource_from("file:///etc/passwd", "https://example.com/").unwrap_err();
        assert!(err.to_string().contains("refused"), "{err}");
    }

    #[test]
    fn textual_download_keeps_full_bytes_past_page_cap() {
        // 3 MiB text/csv attachment: bytes whole (32 MiB
        // download cap), rendered body capped at 2 MiB,
        // truncated (download refusal) NOT set.
        let body = vec![b'a'; 3 * 1024 * 1024];
        let headers = vec![
            ("content-type".to_string(), "text/csv".to_string()),
            (
                "content-disposition".to_string(),
                "attachment; filename=\"data.csv\"".to_string(),
            ),
        ];
        let fetched = fetched_from_parts(
            "https://example.com/data.csv",
            200,
            "OK",
            &headers,
            &body,
            FetchKind::Document,
            false,
        )
        .unwrap();
        assert_eq!(fetched.bytes.len(), body.len());
        assert!(!fetched.truncated);
        assert!(fetched.body_truncated);
        assert_eq!(fetched.body.len(), MAX_BODY_BYTES);
    }

    #[test]
    fn redirect_method_rewriting_matrix() {
        let req = |method: &str| {
            let mut r = HttpRequest::get();
            r.method = method.into();
            r.content_type = Some("text/plain".into());
            r.body = b"payload".to_vec();
            r.headers = vec![
                ("Authorization".into(), "Bearer x".into()),
                ("Content-Language".into(), "en".into()),
                ("X-Custom".into(), "keep".into()),
                ("Range".into(), "bytes=10-".into()),
            ];
            r
        };
        // 303: everything except HEAD becomes GET, body dropped.
        for method in ["GET", "POST", "PUT", "DELETE"] {
            let next = redirect_next_request(303, &req(method), false);
            assert_eq!(next.method, "GET", "303 {method}");
            assert!(next.body.is_empty() && next.content_type.is_none());
            assert!(
                !next
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-language")),
                "entity header survived body drop"
            );
            assert!(next.headers.iter().any(|(k, _)| k == "X-Custom"));
        }
        assert_eq!(
            redirect_next_request(303, &req("HEAD"), false).method,
            "HEAD"
        );
        // 301/302: only POST becomes GET; other writes preserved.
        for status in [301, 302] {
            assert_eq!(
                redirect_next_request(status, &req("POST"), false).method,
                "GET"
            );
            for method in ["PUT", "PATCH", "DELETE", "HEAD", "GET"] {
                let next = redirect_next_request(status, &req(method), false);
                assert_eq!(next.method, method, "{status} {method}");
                assert_eq!(next.body, b"payload", "{status} {method} body");
            }
        }
        // 307/308: method and body always preserved.
        for status in [307, 308] {
            for method in ["POST", "PUT", "DELETE"] {
                let next = redirect_next_request(status, &req(method), false);
                assert_eq!(next.method, method);
                assert_eq!(next.body, b"payload");
            }
        }
        // Cross-origin strips credentials + range validators,
        // keeps other custom headers; same-origin keeps all.
        let cross = redirect_next_request(307, &req("POST"), true);
        assert!(!cross.headers.iter().any(
            |(k, _)| k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("range")
        ));
        assert!(cross.headers.iter().any(|(k, _)| k == "X-Custom"));
        let same = redirect_next_request(307, &req("POST"), false);
        assert!(same
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
        // Fragment inheritance.
        assert_eq!(
            inherit_fragment("https://e.com/a#section", "https://e.com/b"),
            "https://e.com/b#section"
        );
        assert_eq!(
            inherit_fragment("https://e.com/a#section", "https://e.com/b#other"),
            "https://e.com/b#other"
        );
        assert_eq!(
            inherit_fragment("https://e.com/a", "https://e.com/b"),
            "https://e.com/b"
        );
        assert!(is_redirect_status(308) && !is_redirect_status(300) && !is_redirect_status(304));
        assert_eq!(MAX_REDIRECTS, 20);
    }

    /// One-shot local HTTP server: `handler(request) -> response`
    /// for exactly `count` requests; returns captured requests.
    fn serve_n(
        count: usize,
        handler: impl Fn(&str) -> String + Send + 'static,
    ) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..count {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let response = handler(&request);
                seen.push(request);
                let _ = stream.write_all(response.as_bytes());
            }
            seen
        });
        (port, server)
    }

    #[test]
    fn redirect_chain_beyond_five_and_loop_cap() {
        // Eight-hop chain (SSO shape) succeeds under the cap of 20.
        let (port, server) = serve_n(9, |request| {
            let path = request.split_whitespace().nth(1).unwrap_or("/");
            let hop: usize = path
                .trim_start_matches("/hop")
                .parse()
                .unwrap_or(usize::MAX);
            if hop < 8 {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: /hop{}\r\nContent-Length: 0\r\n\r\n",
                    hop + 1
                )
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ndone"
                    .to_string()
            }
        });
        let fetched = fetch(&format!("http://127.0.0.1:{port}/hop0")).unwrap();
        assert_eq!(fetched.body, "done");
        assert_eq!(server.join().unwrap().len(), 9);
        // A true loop terminates at the cap with a named error.
        let (port, server) = serve_n(MAX_REDIRECTS + 1, |_| {
            "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".to_string()
        });
        let err = fetch(&format!("http://127.0.0.1:{port}/loop")).unwrap_err();
        assert!(err.to_string().contains("too many redirects"), "{err}");
        assert_eq!(server.join().unwrap().len(), MAX_REDIRECTS + 1);
    }

    #[test]
    fn coep_corp_gate_cross_origin_stylesheet_use() {
        // Document response carries COOP/COEP/Permissions-
        // Policy/XFO; a cross-origin stylesheet without CORP
        // must not be applied under require-corp, one with
        // CORP cross-origin must.
        let (port, server) = serve_n(2, |request| {
            let (body, corp) = if request.contains("/allowed.css") {
                (
                    ".allowed { color: red }",
                    "Cross-Origin-Resource-Policy: cross-origin\r\n",
                )
            } else {
                (".blocked { color: blue }", "")
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n{corp}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
        });
        let html = format!(
            "<html><head>\
             <link rel=\"stylesheet\" href=\"http://127.0.0.1:{port}/blocked.css\">\
             <link rel=\"stylesheet\" href=\"http://127.0.0.1:{port}/allowed.css\">\
             </head><body>hi</body></html>"
        );
        let mut doc = parse_html(&html, "https://example.com/page");
        // http subresources on an https page would hit mixed
        // content first; use an http document on another
        // origin (different host) so CORP/COEP is the gate.
        doc.source_url = "http://example.com/page".to_string();
        doc.base_url = doc.source_url.clone();
        doc.apply_response_security_headers(&[
            ("Cross-Origin-Opener-Policy".into(), "same-origin".into()),
            ("Cross-Origin-Embedder-Policy".into(), "require-corp".into()),
            (
                "Permissions-Policy".into(),
                "camera=(), geolocation=(self)".into(),
            ),
            ("X-Frame-Options".into(), "DENY".into()),
        ]);
        assert_eq!(doc.coop, Coop::SameOrigin);
        assert_eq!(doc.coep, Coep::RequireCorp);
        // http public host is not a secure context, so not
        // isolated despite COOP+COEP.
        assert!(!doc.is_secure_context());
        assert!(!doc.cross_origin_isolated());
        assert!(!doc.permissions_policy.feature_allowed(
            "camera",
            &doc.source_url,
            &doc.source_url
        ));
        assert!(doc.framing_block(&["https://example.com/wrap"]).is_some());
        assert!(doc.framing_block(&[]).is_none());
        // Load from a loopback document origin (different
        // port = cross-origin): a public document fetching
        // 127.0.0.1 would be refused by the private-address
        // guard before CORP/COEP ever applies.
        doc.source_url = "http://127.0.0.1:9/page".to_string();
        doc.base_url = doc.source_url.clone();
        let (loaded, failed) = doc.load_external_stylesheets();
        assert_eq!((loaded, failed), (1, 1));
        assert_eq!(server.join().unwrap().len(), 2);
        // The allowed sheet is in the cascade; the blocked
        // one never reached it.
        let css_text = format!("{:?}", doc.stylesheets);
        assert!(css_text.contains("allowed"), "{css_text}");
        assert!(!css_text.contains("blocked"), "{css_text}");
        // Same headers on https: isolated.
        doc.source_url = "https://example.com/page".to_string();
        assert!(doc.is_secure_context());
        assert!(doc.cross_origin_isolated());
    }

    #[test]
    fn put_302_preserved_and_post_302_becomes_get_on_wire() {
        for (method, expect_second) in [("PUT", "PUT /final"), ("POST", "GET /final")] {
            let (port, server) = serve_n(2, |request| {
                if request.contains("/start") {
                    "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
                        .to_string()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
                        .to_string()
                }
            });
            let mut request = HttpRequest::post("text/plain", b"payload".to_vec());
            request.method = method.into();
            request
                .headers
                .push(("Content-Language".into(), "en".into()));
            request.headers.push(("X-Custom".into(), "keep".into()));
            let fetched = fetch_api(
                &format!("http://127.0.0.1:{port}/start"),
                &format!("http://127.0.0.1:{port}/"),
                &request,
            )
            .unwrap();
            assert_eq!(fetched.body, "ok");
            let seen = server.join().unwrap();
            let second = &seen[1];
            assert!(second.starts_with(expect_second), "{method}: {second}");
            assert!(second.contains("X-Custom: keep"), "{second}");
            if method == "PUT" {
                assert!(second.contains("payload"), "{second}");
            } else {
                assert!(!second.contains("payload"), "{second}");
                assert!(
                    !second.to_ascii_lowercase().contains("content-language"),
                    "{second}"
                );
            }
        }
    }

    #[test]
    fn cached_permanent_redirect_skips_network_and_inherits_fragment() {
        let (port, server) = serve_n(2, |request| {
            if request.contains("/old") {
                "HTTP/1.1 301 Moved Permanently\r\nLocation: /new\r\n\
                 Cache-Control: max-age=600\r\nContent-Length: 0\r\n\r\n"
                    .to_string()
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                 Cache-Control: max-age=600\r\nContent-Length: 12\r\n\r\n<h1>New</h1>"
                    .to_string()
            }
        });
        let first = fetch(&format!("http://127.0.0.1:{port}/old")).unwrap();
        assert!(first.body.contains("New"));
        // Second navigation: cached 301 followed from cache,
        // cached /new served; the server sees no more requests
        // (serve_n would block the join otherwise) and the
        // fragment is inherited onto the final URL.
        let second = fetch(&format!("http://127.0.0.1:{port}/old#section")).unwrap();
        assert!(second.body.contains("New"));
        assert!(second.from_cache);
        assert!(
            second.final_url.ends_with("/new#section"),
            "{}",
            second.final_url
        );
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn authorized_get_neither_served_from_nor_stored_in_cache() {
        let (port, server) = serve_n(2, |request| {
            let body = if request.to_ascii_lowercase().contains("authorization") {
                "private"
            } else {
                "public!"
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                 Cache-Control: max-age=600\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        });
        let url = format!("http://127.0.0.1:{port}/page");
        assert_eq!(fetch(&url).unwrap().body, "public!");
        // Authorized: must hit the network, not the fresh entry.
        let mut request = HttpRequest::get();
        request
            .headers
            .push(("Authorization".into(), "Bearer x".into()));
        assert_eq!(fetch_request(&url, &request).unwrap().body, "private");
        // And the authorized response must not have replaced the
        // cached public one.
        let third = fetch(&url).unwrap();
        assert_eq!(third.body, "public!");
        assert!(third.from_cache);
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn post_303_invalidates_cached_target_and_location() {
        // Prime /home in cache, POST /submit -> 303 /home, and
        // the follow-up GET /home must refetch (server count),
        // not serve the primed copy.
        let (port, server) = serve_n(3, |request| {
            if request.starts_with("POST /submit") {
                "HTTP/1.1 303 See Other\r\nLocation: /home\r\nContent-Length: 0\r\n\r\n".to_string()
            } else if request.contains("/submit") {
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                 Cache-Control: max-age=600\r\nContent-Length: 4\r\n\r\nform"
                    .to_string()
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                 Cache-Control: max-age=600\r\nContent-Length: 13\r\n\r\n<h1>Home</h1>"
                    .to_string()
            }
        });
        assert!(fetch(&format!("http://127.0.0.1:{port}/home"))
            .unwrap()
            .body
            .contains("Home"));
        let fetched = fetch_request(
            &format!("http://127.0.0.1:{port}/submit"),
            &HttpRequest::post("application/x-www-form-urlencoded", b"a=1".to_vec()),
        )
        .unwrap();
        assert!(fetched.body.contains("Home"));
        assert!(!fetched.from_cache, "stale /home served after POST 303");
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[test]
    fn cross_origin_redirect_strips_authorization() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = target.local_addr().unwrap().port();
        let source = TcpListener::bind("127.0.0.1:0").unwrap();
        let source_port = source.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = source.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).unwrap();
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/final\r\nContent-Length: 0\r\n\r\n"
                )
                .as_bytes(),
            );
            let (mut stream, _) = target.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
            );
            request
        });
        let mut request = HttpRequest::get();
        request
            .headers
            .push(("Authorization".into(), "Bearer secret-token".into()));
        let fetched = fetch_api(
            &format!("http://127.0.0.1:{source_port}/start"),
            &format!("http://127.0.0.1:{source_port}/"),
            &request,
        )
        .unwrap();
        assert_eq!(fetched.body, "ok");
        let second = server.join().unwrap();
        assert!(
            !second.to_ascii_lowercase().contains("authorization"),
            "credentials crossed origins: {second}"
        );
        assert!(!second.contains("secret-token"), "{second}");
    }

    #[test]
    fn entities_decode() {
        assert_eq!(
            decode_entities("a &amp; b &#65; &#x42; &mdash; &unknown;"),
            "a & b A B \u{2014} &unknown;"
        );
    }

    #[test]
    fn data_urls_html_plain_base64_and_refusals() {
        let html = fetch("data:text/html,%3Ch1%3EHi%3C/h1%3E").unwrap();
        assert!(html.is_html);
        assert_eq!(html.body, "<h1>Hi</h1>");
        let plain = fetch("data:,hello%20world").unwrap();
        assert!(!plain.is_html);
        assert_eq!(plain.body, "hello world");
        let b64 = fetch("data:text/html;base64,PGgxPkJhc2U2NDwvaDE+").unwrap();
        assert_eq!(b64.body, "<h1>Base64</h1>");
        // Binary data: documents fetch as bytes; the shell
        // renders top-level images and downloads the rest.
        let png = fetch("data:image/png;base64,iVBORw==").unwrap();
        assert_eq!(png.content_type, "image/png");
        assert!(!png.bytes.is_empty());
        assert!(fetch("data:text/html").is_err());
    }

    #[test]
    fn file_urls_and_directory_listing() {
        let dir = std::env::temp_dir().join(format!("crabby-engine-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("page.html");
        std::fs::write(&file, "<h1>Local page</h1>").unwrap();
        let fetched = fetch(&format!("file://{}", file.display())).unwrap();
        assert!(fetched.is_html);
        assert!(fetched.body.contains("Local page"));
        let listing = fetch(&format!("file://{}/", dir.display())).unwrap();
        assert!(listing.body.contains("page.html"), "{}", listing.body);
        assert!(fetch("file:///definitely/not/here.html").is_err());
        assert!(fetch("file://evil.example/etc/passwd").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_response_and_chunked_parsing() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                    Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
        assert_eq!(
            resp.header("content-type"),
            Some("text/html; charset=utf-8")
        );
    }

    #[test]
    fn http_fetch_against_local_server_with_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                if request.contains("/old") {
                    stream
                        .write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n",
                        )
                        .unwrap();
                } else {
                    let body = "<html><head><title>Local</title></head>\
                                <body><h1>Served</h1></body></html>";
                    stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                                 Content-Length: {}\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .unwrap();
                }
            }
        });
        let fetched = fetch(&format!("http://127.0.0.1:{port}/old")).unwrap();
        assert_eq!(fetched.final_url, format!("http://127.0.0.1:{port}/new"));
        assert!(fetched.body.contains("Served"));
        server.join().unwrap();
    }

    #[test]
    fn https_to_plain_http_server_fails_without_downgrade() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            if let Some(mut stream) = accept_timeout(&listener) {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
            }
        });
        let err = fetch(&format!("https://127.0.0.1:{port}/")).unwrap_err();
        assert!(matches!(err, FetchError::Tls(_)), "{err}");
        server.join().unwrap();
    }

    #[test]
    fn http_via_proxy_uses_absolute_form_and_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(
                request.starts_with("GET http://example.com/page HTTP/1.1"),
                "{request}"
            );
            assert!(request.contains("Proxy-Authorization: Basic "), "{request}");
            let body = "<h1>Via proxy</h1>";
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                         Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
        });
        let proxy = parse_proxy(&format!("http://user:pass@127.0.0.1:{port}")).unwrap();
        assert!(!format!("{proxy:?}").contains("pass"));
        let fetched = fetch_http_via(
            "http://example.com/page",
            0,
            Some(&proxy),
            FetchKind::Document,
        )
        .unwrap();
        assert!(fetched.body.contains("Via proxy"));
        server.join().unwrap();
    }

    #[test]
    fn https_via_proxy_connect_tunnel_then_tls() {
        // Proxy accepts CONNECT, then speaks plaintext: TLS must
        // fail (proves tunnel + no downgrade), not succeed.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            // Client may error before connecting (no CA bundle);
            // then there is no CONNECT to assert on.
            let Some(mut stream) = accept_timeout(&listener) else {
                return;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(
                request.starts_with("CONNECT example.com:443 HTTP/1.1"),
                "{request}"
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            let _ = stream.read(&mut buf); // ClientHello
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
        });
        let proxy = parse_proxy(&format!("http://127.0.0.1:{port}")).unwrap();
        let err = fetch_http_via("https://example.com/", 0, Some(&proxy), FetchKind::Document)
            .unwrap_err();
        assert!(matches!(err, FetchError::Tls(_)), "{err}");
        server.join().unwrap();
    }

    #[test]
    fn http_gzip_body_is_decoded() {
        // gzip.compress of the body below (Python, mtime=0).
        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        let gz = unhex("1f8b0800000000000203b3c928c9cdb1b3c9484d4cb1b329c92cc949b573afca2cb0d187b06df4213249f9299540558660c982d41485e4a2c4248582c4f454a00a43a03288027db069006a89d6ae54000000");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(
                request.contains("Accept-Encoding: gzip, deflate"),
                "{request}"
            );
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                 Content-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                gz.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&gz).unwrap();
        });
        let fetched = fetch(&format!("http://127.0.0.1:{port}/")).unwrap();
        assert!(
            fetched.body.contains("Gzipped crab page"),
            "{}",
            fetched.body
        );
        server.join().unwrap();
    }

    #[test]
    fn external_stylesheet_and_script_load_in_order() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (mime, body) = if request.contains("/site.css") {
                    ("text/css", "h1 { color: rgb(1, 2, 3); }")
                } else {
                    (
                        "text/javascript",
                        "document.getElementById('h').textContent = 'external script ran';",
                    )
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\n\
                             Content-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .unwrap();
            }
        });
        let html = format!(
            "<html><head><link rel=\"stylesheet\" href=\"/site.css\"></head>\
             <body><h1 id=\"h\">before</h1>\
             <script src=\"/app.js\"></script></body></html>"
        );
        let mut doc = parse_html(&html, &format!("http://127.0.0.1:{port}/index.html"));
        assert_eq!(doc.load_external_stylesheets(), (1, 0));
        assert!(doc
            .notes
            .iter()
            .any(|n| n.contains("external stylesheet(s) loaded")));
        let report = crate::js::run_document_scripts(&mut doc);
        assert_eq!(report.ran, 1, "{:?}", report.errors);
        assert!(doc.plain_text().contains("external script ran"));
        let layout = layout_document(&doc, 900.0, 1.0, &approx_measure);
        assert!(layout.items.iter().any(|p| matches!(
            p,
            Paint::Text { color, .. } if *color == CssColor::rgb(1, 2, 3)
        )));
        server.join().unwrap();
    }

    fn text_pos(layout: &Layout, needle: &str) -> (f32, f32) {
        layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Text { x, y, text, .. } if text == needle => Some((*x, *y)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("text {needle:?} not laid out"))
    }

    #[test]
    fn flex_row_grow_gap_and_justify() {
        let html = r#"<html><head><style>
            body{margin:0}
            .row{display:flex;gap:20px}
            .a{flex:1;background:#111111;padding:10px}
            .b{flex:2;background:#222222;padding:10px}
            .bar{display:flex;justify-content:space-between}
            </style></head><body>
            <div class="row"><div class="a">Alpha</div><div class="b">Beta</div></div>
            <div class="bar"><span>Left</span><span>Right</span></div>
            </body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (ax, ay) = text_pos(&layout, "Alpha");
        let (bx, by) = text_pos(&layout, "Beta");
        assert!((ay - by).abs() < 1.0, "same row: {ay} vs {by}");
        // flex 1:2 over 900-20 gap: a=293, b=587 (+padding inside).
        assert!(
            bx - ax > 280.0 && bx - ax < 330.0,
            "grow split bx-ax={}",
            bx - ax
        );
        let (lx, _) = text_pos(&layout, "Left");
        let (rx, _) = text_pos(&layout, "Right");
        assert!(lx < 10.0 && rx > 800.0, "space-between {lx} {rx}");
    }

    #[test]
    fn grid_areas_explicit_lines_and_justify_items() {
        let html = r#"<html><head><style>
            body{margin:0}
            .g{display:grid;grid-template-columns:200px 200px 200px;gap:10px;
               grid-template-areas:"head head side" "main main side";}
            .head{grid-area:head}.side{grid-area:side}.main{grid-area:main}
            .h{display:grid;grid-template-columns:100px 100px 100px;justify-items:center}
            .pin{grid-column:3;grid-row:1;width:40px}
            .neg{grid-column:-2/-1;grid-row:2;width:40px}
            </style></head><body>
            <div class="g"><div class="main">MainCell</div><div class="side">SideCell</div><div class="head">HeadCell</div></div>
            <div class="h"><div class="pin">Pin</div><div class="neg">Neg</div></div>
            </body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (hx, hy) = text_pos(&layout, "HeadCell");
        let (sx, sy) = text_pos(&layout, "SideCell");
        let (mx, my) = text_pos(&layout, "MainCell");
        assert!(hx < 10.0 && sx > 400.0, "areas head {hx} side {sx}");
        assert!(
            my > hy + 10.0 && (sy - hy).abs() < 2.0,
            "area rows {hy} {sy} {my}"
        );
        assert!(mx < 10.0);
        // Explicit column 3 + justify-items:center in a 100px
        // track: 40px item starts at 200 + 30 = 230.
        let (px, _) = text_pos(&layout, "Pin");
        assert!((px - 230.0).abs() < 3.0, "pin x {px}");
        // Negative lines -2/-1 = last track, centered the same.
        let (nx, _) = text_pos(&layout, "Neg");
        assert!((nx - 230.0).abs() < 3.0, "neg x {nx}");
    }

    #[test]
    fn align_content_is_not_justify_content() {
        // Regression: align-content used to overwrite
        // justify-content, shifting items horizontally.
        let html = r#"<html><head><style>
            body{margin:0}
            .wrap{display:flex;flex-wrap:wrap;height:200px;align-content:space-between;width:300px}
            .cell{width:140px;height:40px}
            .grid{display:grid;grid-template-columns:100px;height:200px;align-content:end}
            </style></head><body>
            <div class="wrap"><div class="cell">One</div><div class="cell">Two</div><div class="cell">Three</div></div>
            <div class="grid"><div>GridEnd</div></div>
            </body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (ox, oy) = text_pos(&layout, "One");
        let (tx, ty) = text_pos(&layout, "Three");
        assert!(ox < 10.0 && tx < 10.0, "no horizontal shift {ox} {tx}");
        // Two 40px lines in 200px: space-between puts line 2
        // at y=160 (text baseline ~ +16).
        assert!(ty - oy > 140.0, "lines spread {oy} -> {ty}");
        let (_, gy) = text_pos(&layout, "GridEnd");
        assert!(gy > 360.0, "grid align-content:end {gy}");
    }

    #[test]
    fn widget_owner_fieldset_and_select_value() {
        let html = r#"<html><body>
            <input name="outside" value="1" form="f">
            <form id="f" action="/go" method="post" enctype="multipart/form-data">
              <fieldset disabled><legend><input name="legend_in" value="a"></legend>
              <input name="field_off" value="b"></fieldset>
              <select name="lang"><option value="en">English</option>
              <option value="de" selected>Deutsch</option></select>
              <button name="go">Go</button>
            </form></body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let outside = layout
            .controls
            .iter()
            .find(|c| c.name == "outside")
            .unwrap();
        assert_eq!(outside.form.as_ref().map(|f| f.index), Some(0));
        assert_eq!(
            outside.form.as_ref().map(|f| f.enctype.as_str()),
            Some("multipart/form-data")
        );
        let legend = layout
            .controls
            .iter()
            .find(|c| c.name == "legend_in")
            .unwrap();
        assert!(!legend.disabled, "first legend stays enabled");
        let off = layout
            .controls
            .iter()
            .find(|c| c.name == "field_off")
            .unwrap();
        assert!(off.disabled, "fieldset[disabled] disables widgets");
        let select = layout.controls.iter().find(|c| c.name == "lang").unwrap();
        // Submission value, not the label.
        assert_eq!(select.value, "de");
        let go = layout.controls.iter().find(|c| c.name == "go").unwrap();
        assert_eq!(go.value, "", "button without value attr submits empty");
    }

    #[test]
    fn flex_column_wrap_order_and_align() {
        let html = r#"<html><head><style>
            body{margin:0}
            .col{display:flex;flex-direction:column;gap:10px;align-items:center}
            .wrap{display:flex;flex-wrap:wrap;gap:10px}
            .item{width:400px;background:#eeeeee}
            .second{order:2}.first{order:1}.third{order:3}
            </style></head><body>
            <div class="col"><div>Top</div><div>Bottom</div></div>
            <div class="wrap"><div class="item second">WrappedB</div><div class="item first">WrappedA</div><div class="item third">WrappedC</div></div>
            </body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (tx, ty) = text_pos(&layout, "Top");
        let (_bx, by) = text_pos(&layout, "Bottom");
        assert!(by > ty + 20.0, "column stacks with gap {ty} {by}");
        assert!(tx > 300.0, "align-items center centers shrink item x={tx}");
        let (ax, ay) = text_pos(&layout, "WrappedA");
        let (bx, by2) = text_pos(&layout, "WrappedB");
        let (_cx, cy) = text_pos(&layout, "WrappedC");
        assert!(
            ax < bx && (ay - by2).abs() < 1.0,
            "order reorders {ax} {bx}"
        );
        assert!(cy > ay + 10.0, "third 400px item wraps {ay} {cy}");
    }

    #[test]
    fn grid_tracks_span_and_gap() {
        let html = r#"<html><head><style>
            body{margin:0}
            .grid{display:grid;grid-template-columns:200px 1fr 1fr;gap:10px}
            .cell{background:#eeeeee;padding:8px}
            .wide{grid-column:span 2}
            </style></head><body><div class="grid">
            <div class="cell">Side</div><div class="cell wide">Wide</div>
            <div class="cell">One</div><div class="cell">Two</div><div class="cell">Three</div>
            </div></body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (sx, sy) = text_pos(&layout, "Side");
        let (wx, wy) = text_pos(&layout, "Wide");
        let (ox, oy) = text_pos(&layout, "One");
        let (tx, _ty) = text_pos(&layout, "Two");
        let (thx, _thy) = text_pos(&layout, "Three");
        assert!(
            (sy - wy).abs() < 1.0 && wx > 200.0,
            "wide beside side {sx} {wx}"
        );
        assert!(oy > sy + 20.0, "second row below {sy} {oy}");
        assert!(
            ox < 20.0 && tx > 200.0 && thx > tx + 200.0,
            "fr tracks {ox} {tx} {thx}"
        );
        // repeat()/minmax() parsing.
        assert_eq!(
            parse_tracks("repeat(3, 1fr)", 16.0),
            vec![TrackSize::Fr(1.0); 3]
        );
        assert_eq!(
            parse_tracks("minmax(120px, 2fr) 25%", 16.0),
            vec![TrackSize::Fr(2.0), TrackSize::Pct(25.0)]
        );
    }

    #[test]
    fn svg_images_decode_and_font_face_is_parsed_labeled() {
        let html = r#"<html><head><style>
            @font-face { font-family: "Crab Sans"; src: url(crab.woff2) format("woff2"); font-weight: 400 700; }
            body { font-family: "Crab Sans", Arial, sans-serif; }
            </style></head><body>
            <p>Webfont text</p>
            <img width="60" height="30" alt="mark"
                 src="data:image/svg+xml;utf8,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 60 30'%3E%3Crect width='60' height='30' fill='%23f06423'/%3E%3Ccircle cx='30' cy='15' r='8' fill='white'/%3E%3C/svg%3E">
            </body></html>"#;
        let mut doc = parse_html(html, "https://example.com/page.html");
        let faces = doc.font_faces();
        assert_eq!(faces.len(), 1);
        assert_eq!(faces[0].family, "Crab Sans");
        assert_eq!(faces[0].weight, (400, 700));
        assert!(
            doc.notes
                .iter()
                .any(|n| n.contains("@font-face") && n.contains("fetched on load")),
            "{:?}",
            doc.notes
        );
        // WOFF2-only: fetch is attempted, decode fails
        // honestly (no Brotli yet), fallback stack stays.
        assert_eq!(doc.load_webfonts(), (0, 1));
        assert!(
            doc.webfont_errors[0].1.contains("Brotli"),
            "{:?}",
            doc.webfont_errors
        );
        assert!(doc.notes.iter().any(|n| n.contains("could not be loaded")));
        assert_eq!(doc.load_images(), (1, 0), "errors {:?}", doc.image_errors);
        let layout = layout_document(&doc, 900.0, 1.0, &approx_measure);
        let decoded = layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Image { image, .. } => image.clone(),
                _ => None,
            })
            .expect("decoded SVG image paint");
        assert_eq!((decoded.width, decoded.height), (60, 30));
        assert_eq!(decoded.pixel(2, 2) >> 16 & 0xff, 0xf0);
        // font-family stack is carried into paint runs.
        let families = layout.items.iter().find_map(|p| match p {
            Paint::Text {
                text, font_family, ..
            } if text.contains("Webfont") => Some(font_family.clone()),
            _ => None,
        });
        assert_eq!(
            families,
            Some(vec![
                "Crab Sans".to_string(),
                "Arial".to_string(),
                "sans-serif".to_string()
            ])
        );
    }

    #[test]
    fn images_decode_and_size_from_data_uri() {
        const LAYOUT: &str = include_str!("../tests/fixtures/layout.html");
        let mut doc = parse_html(LAYOUT, "https://example.com/layout.html");
        assert_eq!(doc.load_images(), (1, 0), "errors {:?}", doc.image_errors);
        let layout = layout_document(&doc, 1100.0, 1.0, &approx_measure);
        let img = layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Image { w, h, image, .. } => Some((*w, *h, image.clone())),
                _ => None,
            })
            .expect("image paint");
        assert_eq!((img.0, img.1), (240.0, 160.0));
        let decoded = img.2.expect("decoded pixels");
        assert_eq!((decoded.width, decoded.height), (240, 160));
        // srcset picks the largest width candidate.
        assert_eq!(
            pick_srcset("small.png 320w, large.png 1024w").as_deref(),
            Some("large.png")
        );
    }

    #[test]
    fn form_widgets_layout_and_state() {
        const LAYOUT: &str = include_str!("../tests/fixtures/layout.html");
        let doc = parse_html(LAYOUT, "https://example.com/layout.html");
        let layout = layout_document(&doc, 1100.0, 1.0, &approx_measure);
        assert!(
            layout.controls.len() >= 12,
            "controls {}",
            layout.controls.len()
        );
        let search = layout
            .controls
            .iter()
            .find(|c| c.name == "q")
            .expect("search input");
        assert_eq!(search.value, "shore crabs");
        assert_eq!(search.form.as_ref().map(|f| f.method.as_str()), Some("get"));
        assert_eq!(
            search.form.as_ref().and_then(|f| f.action.as_deref()),
            Some("https://example.com/search")
        );
        let select = layout
            .controls
            .iter()
            .find(|c| c.name == "sort")
            .expect("select");
        // Widget value is the option value, not its label.
        assert_eq!(select.value, "new");
        let checkbox = layout
            .controls
            .iter()
            .find(|c| c.name == "photos")
            .expect("checkbox");
        assert!(checkbox.checked);
        // Caller state overrides DOM defaults on relayout.
        let mut state = FormState::new();
        state.set_value(&search.key, "typed by user");
        state.set_checked(&checkbox.key, false);
        state.focused = Some(search.key.clone());
        let layout2 = layout_document_with_state(&doc, 1100.0, 1.0, &approx_measure, &state);
        let search2 = layout2.controls.iter().find(|c| c.name == "q").unwrap();
        assert_eq!(search2.value, "typed by user");
        assert!(
            layout2.items.iter().any(|p| matches!(
                p,
                Paint::Control { focused: true, value, .. } if value == "typed by user"
            )),
            "focused control painted"
        );
        assert!(
            !layout2
                .controls
                .iter()
                .find(|c| c.name == "photos")
                .unwrap()
                .checked
        );
        // Hit testing finds the control at its center.
        let hit = layout2
            .control_at(search2.x + search2.w / 2.0, search2.y + search2.h / 2.0)
            .expect("control hit");
        assert_eq!(hit.name, "q");
    }

    #[test]
    fn windows_1252_body_decodes() {
        let bytes = [b'c', b'a', b'f', 0xe9, b' ', 0x93, b'x', 0x94];
        assert_eq!(
            decode_body(&bytes, Some("windows-1252".into())),
            "caf\u{e9} \u{201c}x\u{201d}"
        );
    }
    /// Read one HTTP request (headers + Content-Length body).
    fn read_request(stream: &mut TcpStream) -> String {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&raw[..split]).into_owned();
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if raw.len() >= split + 4 + len {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    #[test]
    fn cookies_stored_sent_and_cache_hit_against_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            // Request 1: /set plants a cookie and is cacheable.
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request(&mut stream);
            assert!(req.contains("GET /set "), "{req}");
            let body = "<html><body>planted</body></html>";
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                         Set-Cookie: crabby_sid=abc123; Path=/; HttpOnly\r\n\
                         Cache-Control: max-age=60\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            // Request 2: /echo must carry the cookie. (The repeat
            // /set fetch in between is a cache hit: no request.)
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request(&mut stream);
            assert!(req.contains("GET /echo "), "{req}");
            assert!(req.contains("Cookie: "), "{req}");
            assert!(req.contains("crabby_sid=abc123"), "{req}");
            let body = "<html><body>echo</body></html>";
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                         Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
        });
        let first = fetch(&format!("http://127.0.0.1:{port}/set")).unwrap();
        assert!(!first.from_cache);
        let second = fetch(&format!("http://127.0.0.1:{port}/set")).unwrap();
        assert!(second.from_cache, "fresh entry must not refetch");
        assert!(second.body.contains("planted"));
        let echo = fetch(&format!("http://127.0.0.1:{port}/echo")).unwrap();
        assert!(echo.body.contains("echo"));
        server.join().unwrap();
    }

    #[test]
    fn cross_site_navigation_cookie_rules_against_local_server() {
        // Plant Strict / explicit-Lax / Lax-by-default cookies,
        // then arrive cross-site: a GET navigation carries both
        // Lax cookies but not Strict (and the default
        // third-party block must not refuse the navigation), a
        // form POST carries only the freshly set Lax-by-default
        // cookie (Lax-Allow-Unsafe grace).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for i in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let req = read_request(&mut stream);
                requests.push(req);
                let body = "<html><body>ok</body></html>";
                let cookies = if i == 0 {
                    "Set-Cookie: lane2_strict=1; Path=/; SameSite=Strict\r\n\
                     Set-Cookie: lane2_lax=1; Path=/; SameSite=Lax\r\n\
                     Set-Cookie: lane2_default=1; Path=/\r\n"
                } else {
                    ""
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{cookies}\
                             Cache-Control: no-store\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .unwrap();
            }
            requests
        });
        fetch(&format!("http://127.0.0.1:{port}/plant")).unwrap();
        fetch_from(
            &format!("http://127.0.0.1:{port}/landing"),
            "https://news.example.com/article",
        )
        .unwrap();
        let mut request = HttpRequest::post("application/x-www-form-urlencoded", b"a=b".to_vec());
        request.credentials = CredentialsMode::Include;
        fetch_request_from(
            &format!("http://127.0.0.1:{port}/callback"),
            &request,
            "https://news.example.com/form",
            ReferrerPolicy::default(),
        )
        .unwrap();
        let requests = server.join().unwrap();
        assert!(requests[1].starts_with("GET /landing "), "{}", requests[1]);
        assert!(requests[1].contains("lane2_lax=1"), "{}", requests[1]);
        assert!(requests[1].contains("lane2_default=1"), "{}", requests[1]);
        assert!(!requests[1].contains("lane2_strict"), "{}", requests[1]);
        assert!(
            requests[2].starts_with("POST /callback "),
            "{}",
            requests[2]
        );
        assert!(requests[2].contains("lane2_default=1"), "{}", requests[2]);
        assert!(!requests[2].contains("lane2_lax"), "{}", requests[2]);
        assert!(!requests[2].contains("lane2_strict"), "{}", requests[2]);
    }

    #[test]
    fn cache_revalidates_with_etag_and_304() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_request(&mut stream);
            let body = "<html><body>versioned</body></html>";
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                         Cache-Control: max-age=0\r\nETag: \"v42\"\r\n\
                         Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            // Revalidation: conditional request, 304 refresh.
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request(&mut stream);
            assert!(req.contains("If-None-Match: \"v42\""), "{req}");
            stream
                .write_all(
                    b"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=60\r\n\
                      ETag: \"v42\"\r\nContent-Length: 0\r\n\r\n",
                )
                .unwrap();
        });
        let url = format!("http://127.0.0.1:{port}/page");
        assert!(!fetch(&url).unwrap().from_cache);
        let revalidated = fetch(&url).unwrap();
        assert!(revalidated.from_cache);
        assert!(revalidated.body.contains("versioned"));
        // Now fresh again: no third request reaches the server.
        assert!(fetch(&url).unwrap().from_cache);
        server.join().unwrap();
    }

    #[test]
    fn cache_stale_windows_modes_and_head_against_local_server() {
        use crate::netstate::CacheMode;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let respond = |stream: &mut TcpStream, status: &str, cc: &str, body: &str| {
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\n\
                             Cache-Control: {cc}\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .unwrap();
            };
            // 1: /swr first fill, immediately stale but in window.
            let (mut s, _) = listener.accept().unwrap();
            assert!(read_request(&mut s).contains("GET /swr "));
            respond(
                &mut s,
                "200 OK",
                "max-age=0, stale-while-revalidate=600",
                "v1",
            );
            // 2: SWR revalidation (caller still got v1).
            let (mut s, _) = listener.accept().unwrap();
            assert!(read_request(&mut s).contains("GET /swr "));
            respond(&mut s, "200 OK", "max-age=600", "v2");
            // 3: /sie first fill.
            let (mut s, _) = listener.accept().unwrap();
            assert!(read_request(&mut s).contains("GET /sie "));
            respond(&mut s, "200 OK", "max-age=0, stale-if-error=600", "good");
            // 4: /sie refetch fails 503 -> stale rescue.
            let (mut s, _) = listener.accept().unwrap();
            assert!(read_request(&mut s).contains("GET /sie "));
            respond(&mut s, "503 Service Unavailable", "no-store", "down");
            // 5: /mode fill via fetch_api.
            let (mut s, _) = listener.accept().unwrap();
            assert!(read_request(&mut s).contains("GET /mode "));
            respond(&mut s, "200 OK", "max-age=600", "m1");
            // 6: reload bypasses the fresh entry.
            let (mut s, _) = listener.accept().unwrap();
            assert!(read_request(&mut s).contains("GET /mode "));
            respond(&mut s, "200 OK", "max-age=600", "m2");
            // 7: request Cache-Control: no-cache revalidates.
            let (mut s, _) = listener.accept().unwrap();
            let req = read_request(&mut s);
            assert!(req.contains("GET /mode "), "{req}");
            assert!(
                req.to_ascii_lowercase().contains("cache-control: no-cache"),
                "{req}"
            );
            respond(&mut s, "200 OK", "max-age=600", "m3");
            // 8: /nostore fill is not stored.
            let (mut s, _) = listener.accept().unwrap();
            assert!(read_request(&mut s).contains("GET /nostore "));
            respond(&mut s, "200 OK", "max-age=600", "n1");
            // 9: /head GET fill, stale with validator.
            let (mut s, _) = listener.accept().unwrap();
            assert!(read_request(&mut s).contains("GET /head "));
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                  Cache-Control: max-age=0\r\nETag: \"h1\"\r\n\
                  Content-Length: 4\r\n\r\nhead",
            )
            .unwrap();
            // 10: HEAD refreshes freshness (no body on the wire).
            let (mut s, _) = listener.accept().unwrap();
            assert!(read_request(&mut s).contains("HEAD /head "));
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                  Cache-Control: max-age=600\r\nETag: \"h1\"\r\n\
                  Content-Length: 4\r\n\r\n",
            )
            .unwrap();
        });
        let base = format!("http://127.0.0.1:{port}");
        // SWR: stale v1 served, revalidation refreshes to v2.
        assert_eq!(fetch(&format!("{base}/swr")).unwrap().body, "v1");
        let stale = fetch(&format!("{base}/swr")).unwrap();
        assert_eq!(stale.body, "v1", "SWR serves stale first");
        assert!(stale.from_cache);
        assert!(stale
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("warning") && v.starts_with("110")));
        assert_eq!(fetch(&format!("{base}/swr")).unwrap().body, "v2");
        // SIE: 503 replaced by stale entry with Warning 111.
        assert_eq!(fetch(&format!("{base}/sie")).unwrap().body, "good");
        let rescued = fetch(&format!("{base}/sie")).unwrap();
        assert_eq!(rescued.body, "good");
        assert!(rescued.from_cache);
        assert!(rescued
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("warning") && v.starts_with("111")));
        // fetch_api cache modes.
        let mut req = HttpRequest::get();
        assert_eq!(
            fetch_api(&format!("{base}/mode"), &base, &req)
                .unwrap()
                .body,
            "m1"
        );
        let hit = fetch_api(&format!("{base}/mode"), &base, &req).unwrap();
        assert_eq!(hit.body, "m1");
        assert!(hit.from_cache, "fetch() GET uses the HTTP cache");
        req.cache = CacheMode::Reload;
        assert_eq!(
            fetch_api(&format!("{base}/mode"), &base, &req)
                .unwrap()
                .body,
            "m2"
        );
        req.cache = CacheMode::Default;
        req.headers = vec![("Cache-Control".into(), "no-cache".into())];
        assert_eq!(
            fetch_api(&format!("{base}/mode"), &base, &req)
                .unwrap()
                .body,
            "m3"
        );
        req.headers = Vec::new();
        req.cache = CacheMode::NoStore;
        assert_eq!(
            fetch_api(&format!("{base}/nostore"), &base, &req)
                .unwrap()
                .body,
            "n1"
        );
        req.cache = CacheMode::OnlyIfCached;
        assert!(
            fetch_api(&format!("{base}/nostore"), &base, &req).is_err(),
            "no-store response must not be stored"
        );
        assert!(
            fetch_api(&format!("{base}/never"), &base, &req).is_err(),
            "only-if-cached miss is an error, not a request"
        );
        // HEAD update: stale GET entry becomes fresh.
        assert_eq!(fetch(&format!("{base}/head")).unwrap().body, "head");
        let mut head = HttpRequest::get();
        head.method = "HEAD".into();
        head.cache = CacheMode::Reload;
        let head_res = fetch_api(&format!("{base}/head"), &base, &head).unwrap();
        assert_eq!(head_res.status, 200);
        let after = fetch(&format!("{base}/head")).unwrap();
        assert_eq!(after.body, "head");
        assert!(after.from_cache, "HEAD refreshed the GET entry");
        server.join().unwrap();
    }

    #[test]
    fn form_post_then_303_redirect_with_cookie() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request(&mut stream);
            assert!(req.starts_with("POST /login HTTP/1.1"), "{req}");
            assert!(
                req.contains("Content-Type: application/x-www-form-urlencoded"),
                "{req}"
            );
            assert!(
                req.contains("user=a%40example.com&pass=secret+word"),
                "{req}"
            );
            stream
                .write_all(
                    b"HTTP/1.1 303 See Other\r\nLocation: /home\r\n\
                      Set-Cookie: crabby_session=xyz; Path=/; HttpOnly\r\n\
                      Content-Length: 0\r\n\r\n",
                )
                .unwrap();
            // 303 turns the follow-up into a GET carrying the
            // session cookie set by the redirect response.
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request(&mut stream);
            assert!(req.starts_with("GET /home HTTP/1.1"), "{req}");
            assert!(req.contains("crabby_session=xyz"), "{req}");
            let body = "<html><head><title>Home</title></head><body>Welcome</body></html>";
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                         Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
        });
        let html = format!(
            "<form action=\"http://127.0.0.1:{port}/login\" method=\"post\">\
             <input type=\"email\" name=\"user\">\
             <input type=\"password\" name=\"pass\">\
             <input type=\"submit\" value=\"Sign in\"></form>"
        );
        let doc = parse_html(&html, &format!("http://127.0.0.1:{port}/"));
        let mut form = doc.forms().into_iter().next().unwrap();
        assert!(form.set_value("user", "a@example.com"));
        assert!(form.set_value("pass", "secret word"));
        let fetched = crate::forms::submit_form(&form, None).unwrap();
        assert_eq!(fetched.final_url, format!("http://127.0.0.1:{port}/home"));
        assert!(fetched.body.contains("Welcome"));
        server.join().unwrap();
    }

    #[test]
    fn leap19_fetch_range_sends_range_and_if_range() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request(&mut stream);
            assert!(req.contains("Range: bytes=4-"), "{req}");
            assert!(req.contains("If-Range: \"v1\""), "{req}");
            stream
                .write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 4-9/10\r\nETag: \"v1\"\r\nContent-Length: 6\r\n\r\n456789",
                )
                .unwrap();
        });
        let fetched = fetch_range(
            &format!("http://127.0.0.1:{port}/file.bin"),
            4,
            Some("\"v1\""),
        )
        .unwrap();
        assert_eq!(fetched.status, 206);
        assert_eq!(fetched.bytes, b"456789");
        server.join().unwrap();
        // Non-http schemes refuse instead of faking a range.
        assert!(fetch_range("file:///tmp/x.bin", 4, None).is_err());
        assert!(fetch_range("data:text/plain,hello", 2, None).is_err());
    }

    #[test]
    fn fetch_api_custom_headers_forbidden_dropped_and_manual_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_request(&mut stream);
            assert!(req.starts_with("PUT /thing HTTP/1.1"), "{req}");
            assert!(req.contains("x-custom: kept"), "{req}");
            // Forbidden identity/hop-by-hop headers never reach
            // the wire, and a CRLF value cannot split the request.
            assert!(
                !req.to_ascii_lowercase().contains("cookie: forged"),
                "{req}"
            );
            assert!(!req.contains("Injected"), "{req}");
            assert_eq!(req.matches("Host:").count(), 1, "{req}");
            stream
                .write_all(
                    b"HTTP/1.1 308 Permanent Redirect\r\nLocation: /elsewhere\r\n\
                      Content-Length: 0\r\n\r\n",
                )
                .unwrap();
        });
        let request = HttpRequest {
            method: "PUT".into(),
            content_type: Some("text/plain".into()),
            body: b"payload".to_vec(),
            headers: vec![
                ("x-custom".into(), "kept".into()),
                ("Cookie".into(), "forged=1".into()),
                ("Host".into(), "evil.example".into()),
                ("x-bad".into(), "a\r\nInjected: yes".into()),
            ],
            redirect: RedirectMode::Manual,
            origin: None,
            credentials: CredentialsMode::SameOrigin,
            referrer_url: None,
            referrer_policy: None,
            cache: crate::netstate::CacheMode::Default,
        };
        let fetched = fetch_api(
            &format!("http://127.0.0.1:{port}/thing"),
            &format!("http://127.0.0.1:{port}/"),
            &request,
        )
        .unwrap();
        assert_eq!(fetched.status, 308);
        assert_eq!(fetched.status_text, "Permanent Redirect");
        assert!(fetched
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("location") && v == "/elsewhere"));
        server.join().unwrap();
    }

    #[test]
    fn document_cookie_roundtrip_through_js() {
        let html = "<html><body><p id=\"out\">unset</p><script>\
            document.cookie = 'crabby_js_pref=dark; Path=/';\
            document.getElementById('out').textContent = document.cookie;\
            </script></body></html>";
        let mut doc = parse_html(html, "https://cookies.example.com/");
        let report = crate::js::run_document_scripts(&mut doc);
        assert_eq!(report.errors.len(), 0, "{:?}", report.errors);
        assert!(
            doc.plain_text().contains("crabby_js_pref=dark"),
            "{}",
            doc.plain_text()
        );
        assert!(document_cookie("https://cookies.example.com/").contains("crabby_js_pref=dark"));
    }

    fn text_paint<'a>(layout: &'a Layout, word: &str) -> (f32, f32, i32, Option<usize>) {
        layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Text {
                    x,
                    y,
                    text,
                    z,
                    webfont,
                    ..
                } if text == word => Some((*x, *y, *z, *webfont)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("text paint {word:?} in {:?}", layout.text_runs()))
    }

    fn fill_paint(layout: &Layout, color: CssColor) -> (f32, f32, f32, f32, i32) {
        layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Fill {
                    x,
                    y,
                    w,
                    h,
                    color: c,
                    z,
                    ..
                } if *c == color => Some((*x, *y, *w, *h, *z)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("fill {color:?}"))
    }

    fn fill_clip(layout: &Layout, color: CssColor) -> Option<ClipRect> {
        layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Fill { color: c, clip, .. } if *c == color => Some(*clip),
                _ => None,
            })
            .unwrap_or_else(|| panic!("fill {color:?}"))
    }

    fn text_clip(layout: &Layout, word: &str) -> Option<ClipRect> {
        layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Text { text, clip, .. } if text == word => Some(*clip),
                _ => None,
            })
            .unwrap_or_else(|| panic!("text paint {word:?}"))
    }

    #[test]
    fn webfonts_fetch_decode_and_measure_data_woff_and_ttf() {
        let woff64 = base64_encode(crate::webfonts::TEST_WOFF);
        let ttf64 = base64_encode(crate::webfonts::TEST_TTF);
        let html = format!(
            "<html><head><style>\
             @font-face {{ font-family: CrabWoff; src: url(data:font/woff;base64,{woff64}) format('woff'); }}\
             @font-face {{ font-family: CrabTtf; src: url(data:font/ttf;base64,{ttf64}) format('truetype'); }}\
             @font-face {{ font-family: OnlyLocal; src: local('Crab Local'); }}\
             body {{ margin: 0; }} .w {{ font-family: CrabWoff, sans-serif; }}\
             .t {{ font-family: CrabTtf, sans-serif; }}\
             </style></head><body>\
             <p class=\"w\">Hello world</p><p class=\"t\">Hello world</p>\
             </body></html>"
        );
        let mut doc = parse_html(&html, "https://example.com/page.html");
        // Measure before loading: fallback approximation.
        let before = layout_document(&doc, 900.0, 1.0, &approx_measure);
        let (_, _, _, before_face) = text_paint(&before, "Hello");
        assert_eq!(before_face, None);
        let before_world_x = text_paint(&before, "world").0;

        assert_eq!(doc.load_webfonts(), (2, 1), "{:?}", doc.webfont_errors);
        assert_eq!(doc.webfonts[0].format, "woff");
        assert_eq!(doc.webfonts[1].format, "truetype");
        assert!(doc.webfont_errors[0].1.contains("local("));
        assert!(doc.notes.iter().any(|n| n.contains("2 webfont(s) loaded")));
        // Idempotent second call.
        assert_eq!(doc.load_webfonts(), (0, 0));

        let layout = layout_document(&doc, 900.0, 1.0, &approx_measure);
        let hellos: Vec<Option<usize>> = layout
            .items
            .iter()
            .filter_map(|p| match p {
                Paint::Text { text, webfont, .. } if text == "Hello" => Some(*webfont),
                _ => None,
            })
            .collect();
        assert_eq!(hellos, vec![Some(0), Some(1)]);
        // Layout measured with the real face, not the fallback
        // approximation, so the second word moved.
        let after_world_x = text_paint(&layout, "world").0;
        assert!(
            (after_world_x - before_world_x).abs() > 1.0,
            "world x before {before_world_x} after {after_world_x}"
        );
    }

    #[test]
    fn webfont_relative_to_external_stylesheet_and_http() {
        // External sheet in a subdir; the font URL is relative
        // to the sheet, not the document. Served over local
        // HTTP with a font content type.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                if request.contains("/css/site.css") {
                    let body = "@font-face { font-family: CrabHttp; \
                                src: url(../fonts/crab.woff) format('woff'); } \
                                p { font-family: CrabHttp, sans-serif; }";
                    stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\
                                 Content-Length: {}\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .unwrap();
                } else {
                    assert!(request.contains("/fonts/crab.woff"), "{request}");
                    let body = crate::webfonts::TEST_WOFF;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: font/woff\r\n\
                         Content-Length: {}\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(head.as_bytes()).unwrap();
                    stream.write_all(body).unwrap();
                }
            }
        });
        let html = format!(
            "<html><head><link rel=\"stylesheet\" href=\"css/site.css\"></head>\
             <body><p>Httpfont</p></body></html>"
        );
        let mut doc = parse_html(&html, &format!("http://127.0.0.1:{port}/index.html"));
        assert_eq!(doc.load_external_stylesheets(), (1, 0));
        assert_eq!(doc.load_webfonts(), (1, 0), "{:?}", doc.webfont_errors);
        assert_eq!(doc.webfonts[0].format, "woff");
        assert!(doc.webfonts[0].source_url.contains("/fonts/crab.woff"));
        server.join().unwrap();
    }

    #[test]
    fn float_left_shortens_lines_and_clear_drops_below() {
        let words = "crab ".repeat(60);
        let html = format!(
            "<html><head><style>body{{margin:0}} .wrap{{width:600px}}\
             .side{{float:left;width:150px;height:80px;background:red}}\
             p{{margin:0}} .after{{clear:both}}</style></head><body>\
             <div class=\"wrap\"><div class=\"side\"></div><p>{words}</p>\
             <div class=\"after\">After</div></div></body></html>"
        );
        let (_doc, layout) = laid_out(&html, "https://example.com/");
        let (fx, fy, fw, fh, _) = fill_paint(&layout, CssColor::rgb(255, 0, 0));
        assert_eq!((fx, fy, fw, fh), (0.0, 0.0, 150.0, 80.0));
        // First line starts beside the float, not under it.
        let (first_x, first_y, _, _) = text_paint(&layout, "crab");
        assert!(first_x >= 150.0, "first word x {first_x}");
        assert!(first_y < 80.0);
        // Cleared content starts below the float.
        let (_, after_y, _, _) = text_paint(&layout, "After");
        assert!(after_y >= 80.0, "after baseline {after_y}");
    }

    #[test]
    fn float_right_and_clear_side_and_bfc_containment() {
        let html = "<html><head><style>body{margin:0} .wrap{width:600px}\
            .side{float:right;width:150px;height:90px;background:blue}\
            p{margin:0}</style></head><body><div class=\"wrap\">\
            <div class=\"side\"></div><p>Beside the float</p>\
            <div style=\"clear:left\">ClearLeft</div>\
            <div style=\"clear:both\">ClearBoth</div></div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (fx, _, fw, _, _) = fill_paint(&layout, CssColor::rgb(0, 0, 255));
        assert_eq!((fx, fw), (450.0, 150.0));
        let (beside_x, _, _, _) = text_paint(&layout, "Beside");
        assert!(beside_x < 450.0);
        // clear:left does not clear a right float; clear:both does.
        let (_, left_y, _, _) = text_paint(&layout, "ClearLeft");
        let (_, both_y, _, _) = text_paint(&layout, "ClearBoth");
        assert!(left_y < 90.0, "clear-left baseline {left_y}");
        assert!(both_y >= 90.0, "clear-both baseline {both_y}");

        // BFC (overflow:hidden) contains its float; a plain
        // block lets it overflow over following content.
        let html = "<html><head><style>body{margin:0}\
            .f{float:left;width:100px;height:80px;background:red}\
            .bfc{overflow:hidden}</style></head><body>\
            <div class=\"bfc\"><div class=\"f\"></div><p>Inside</p></div>\
            <div>BelowBfc</div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (_, below_y, _, _) = text_paint(&layout, "BelowBfc");
        assert!(below_y >= 80.0, "below BFC baseline {below_y}");
    }

    #[test]
    fn overflow_hidden_clips_child_to_padding_box() {
        // Child is far larger than the overflow:hidden parent;
        // its paint carries a clip at the parent's padding box
        // (inside the 5px border, including the 10px padding),
        // while the parent's own background is unclipped.
        let html = "<html><head><style>body{margin:0}\
            .clip{width:200px;height:100px;padding:10px;border:5px solid #000;\
            overflow:hidden;background:yellow}\
            .kid{width:400px;height:300px;background:red;\
            position:relative;left:60px}</style></head><body>\
            <div class=\"clip\"><div class=\"kid\"></div></div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (kx, ky, kw, kh, _) = fill_paint(&layout, CssColor::rgb(255, 0, 0));
        // The 400px kid overflows the 200px content box (an
        // explicit width is not clamped to fit) and the
        // relative shift pushes it further right; the clip
        // below is what bounds its paint.
        assert_eq!((kx, ky, kw, kh), (75.0, 15.0, 400.0, 300.0));
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(5.0, 5.0, 220.0, 120.0)),
            "kid clipped to the padding box, not the border or content box"
        );
        assert_eq!(fill_clip(&layout, CssColor::rgb(255, 255, 0)), None);
        // Clipped overflow does not extend the page height:
        // 100 content + 20 padding + 10 border.
        assert_eq!(layout.height, 130.0);
    }

    #[test]
    fn overflow_visible_paints_unclipped() {
        let html = "<html><head><style>body{margin:0}\
            .open{width:200px;height:100px;overflow:visible}\
            .kid{width:400px;height:300px;background:red}</style></head><body>\
            <div class=\"open\"><div class=\"kid\"></div></div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(fill_clip(&layout, CssColor::rgb(255, 0, 0)), None);
        // Visible overflow still extends the scrollable height.
        assert_eq!(layout.height, 300.0);
    }

    #[test]
    fn nested_overflow_clips_intersect() {
        // Inner clip box (150,100,200x150) sticks out of the
        // outer (0,0,300x200); the grandchild's clip is the
        // intersection, and the inner box's own background is
        // clipped by the outer box only.
        let html = "<html><head><style>body{margin:0}\
            .outer{width:300px;height:200px;overflow:hidden}\
            .inner{width:200px;height:150px;margin:100px 0 0 150px;\
            overflow:hidden;background:blue}\
            .kid{width:400px;height:400px;background:red}</style></head><body>\
            <div class=\"outer\"><div class=\"inner\"><div class=\"kid\"></div>\
            </div></div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(150.0, 100.0, 150.0, 100.0))
        );
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(0, 0, 255)),
            Some(ClipRect::new(0.0, 0.0, 300.0, 200.0))
        );
    }

    #[test]
    fn overflow_hidden_clips_text_and_link_hits() {
        // Text below the box and text shifted past its right
        // edge both carry the clip; the shifted link's hit box
        // shrinks to nothing so it is not clickable where it
        // does not paint.
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .clip{width:200px;height:30px;overflow:hidden}\
            .shift{position:relative;left:250px}</style></head><body>\
            <div class=\"clip\"><p>Inside</p>\
            <p class=\"shift\"><a href=\"/x\">ShiftedOut</a></p>\
            <p>BelowOut</p></div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let clip = Some(ClipRect::new(0.0, 0.0, 200.0, 30.0));
        assert_eq!(text_clip(&layout, "Inside"), clip);
        assert_eq!(text_clip(&layout, "ShiftedOut"), clip);
        assert_eq!(text_clip(&layout, "BelowOut"), clip);
        let (sx, sy, _, _) = text_paint(&layout, "ShiftedOut");
        assert!(sx >= 250.0 && sy > 30.0, "shifted run at {sx},{sy}");
        assert_eq!(layout.link_at(sx + 2.0, sy - 2.0), None);
    }

    #[test]
    fn overflow_override_scrollable_and_clip_axis() {
        // A later `visible` overrides an earlier `hidden`;
        // `auto` clips like `hidden` at offset 0 (scrollbars tested below);
        // `overflow-x: clip` alone clips only horizontally and
        // does not establish a BFC.
        let html = "<html><head><style>body{margin:0}\
            .reopen{width:200px;height:100px;overflow:hidden;overflow:visible}\
            .scroller{width:200px;height:100px;overflow:auto}\
            .xonly{width:200px;height:100px;overflow-x:clip}\
            .kid{width:400px;height:300px}\
            .red{background:red} .green{background:green} .blue{background:blue}\
            </style></head><body>\
            <div class=\"reopen\"><div class=\"kid red\"></div></div>\
            <div class=\"scroller\"><div class=\"kid green\"></div></div>\
            <div class=\"xonly\"><div class=\"kid blue\"></div></div>\
            </body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(fill_clip(&layout, CssColor::rgb(255, 0, 0)), None);
        // Scroller sits below the 100px reopen box.
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(0, 128, 0)),
            Some(ClipRect::new(0.0, 100.0, 200.0, 100.0))
        );
        let xclip = fill_clip(&layout, CssColor::rgb(0, 0, 255)).expect("x clip");
        assert_eq!((xclip.x, xclip.w), (0.0, 200.0));
        assert!(xclip.y < -10_000.0 && xclip.h > 10_000.0, "{xclip:?}");

        // overflow:clip contains no floats (no BFC), unlike
        // the overflow:hidden case in the float test above.
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .f{float:left;width:100px;height:80px;background:red}\
            .clipbox{overflow:clip}</style></head><body>\
            <div class=\"clipbox\"><div class=\"f\"></div><p>Inside</p></div>\
            <div>BelowClip</div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (_, below_y, _, _) = text_paint(&layout, "BelowClip");
        assert!(
            below_y < 80.0,
            "clip is not a BFC, below baseline {below_y}"
        );
        // But the float still paints clipped to the clip box.
        let fclip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("float clip");
        assert!(fclip.h < 80.0, "{fclip:?}");
    }

    fn laid_out_scroll(html: &str, state: &ScrollState) -> Layout {
        let doc = parse_html(html, "https://example.com/");
        layout_document_viewport_with_scroll(
            &doc,
            900.0,
            800.0,
            1.0,
            &approx_measure,
            &FormState::default(),
            state,
        )
    }

    #[test]
    fn scrollbar_thumb_geometry_and_inverse() {
        // Viewport 100 of content 400 in a 100px track: thumb
        // is a quarter of the track, travelling the free 75px.
        assert_eq!(scrollbar_thumb(100.0, 100.0, 400.0, 0.0), (0.0, 25.0));
        assert_eq!(scrollbar_thumb(100.0, 100.0, 400.0, 150.0), (37.5, 25.0));
        assert_eq!(scrollbar_thumb(100.0, 100.0, 400.0, 300.0), (75.0, 25.0));
        // Past-the-end offsets clamp to the track end.
        assert_eq!(scrollbar_thumb(100.0, 100.0, 400.0, 999.0), (75.0, 25.0));
        // No overflow: thumb fills the track.
        assert_eq!(scrollbar_thumb(100.0, 100.0, 100.0, 0.0), (0.0, 100.0));
        assert_eq!(scrollbar_thumb(100.0, 100.0, 40.0, 0.0), (0.0, 100.0));
        // Very long content floors at the minimum thumb.
        let (start, len) = scrollbar_thumb(100.0, 100.0, 100_000.0, 99_900.0);
        assert_eq!(len, SCROLLBAR_MIN_THUMB);
        assert_eq!(start, 100.0 - SCROLLBAR_MIN_THUMB);
        // Dragging inverts the mapping (round trip).
        for offset in [0.0, 40.0, 150.0, 299.0, 300.0] {
            let (start, _) = scrollbar_thumb(100.0, 100.0, 400.0, offset);
            let back = scrollbar_offset_for_thumb(100.0, 100.0, 400.0, start);
            assert!(
                (back - offset).abs() < 0.01,
                "{offset} -> {start} -> {back}"
            );
        }
        assert_eq!(scrollbar_offset_for_thumb(100.0, 100.0, 400.0, -50.0), 0.0);
        assert_eq!(
            scrollbar_offset_for_thumb(100.0, 100.0, 400.0, 500.0),
            300.0
        );
        assert_eq!(scrollbar_offset_for_thumb(100.0, 100.0, 100.0, 50.0), 0.0);
    }

    #[test]
    fn overflow_auto_scrolls_content_under_clip() {
        // 300px of content in a 100px auto box: a scroll box
        // with 200px of travel, thumb a third of the track.
        let html = "<html><head><style>body{margin:0}\
            .scroller{width:200px;height:100px;overflow:auto}\
            .kid{width:200px;height:300px;background:red}\
            </style></head><body>\
            <div class=\"scroller\" id=\"s\"><div class=\"kid\"></div></div>\
            </body></html>";
        let layout = laid_out_scroll(html, &ScrollState::default());
        assert_eq!(layout.scroll_boxes.len(), 1);
        let b = &layout.scroll_boxes[0];
        assert_eq!((b.x, b.y, b.w, b.h), (0.0, 0.0, 200.0, 100.0));
        assert_eq!((b.content_w, b.content_h), (200.0, 300.0));
        assert_eq!((b.max_x(), b.max_y()), (0.0, 200.0));
        assert!(b.shows_vbar() && !b.shows_hbar());
        assert_eq!(b.scroll_y, 0.0);
        let thumb = b.vbar_thumb().expect("v thumb");
        assert_eq!(thumb.x, 200.0 - SCROLLBAR_W);
        assert!((thumb.h - 100.0 / 3.0).abs() < 0.01, "{thumb:?}");
        assert_eq!(thumb.y, 0.0);
        // Unscrolled kid paints at the top, clipped to the box.
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).1, 0.0);
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(0.0, 0.0, 200.0, 100.0))
        );

        // Scrolled 60px: kid translates up under the same
        // unmoved clip; the thumb moves proportionally.
        let mut state = ScrollState::new();
        state.set(&b.key, 0.0, 60.0);
        let layout = laid_out_scroll(html, &state);
        let b = &layout.scroll_boxes[0];
        assert_eq!(b.scroll_y, 60.0);
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).1, -60.0);
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(0.0, 0.0, 200.0, 100.0)),
            "clip stays on the padding box while content moves"
        );
        let thumb = b.vbar_thumb().expect("v thumb");
        assert!(
            (thumb.y - (100.0 - 100.0 / 3.0) * 0.3).abs() < 0.01,
            "{thumb:?}"
        );

        // Past-the-end and negative stored offsets clamp.
        state.set(&b.key, 0.0, 9999.0);
        let layout = laid_out_scroll(html, &state);
        assert_eq!(layout.scroll_boxes[0].scroll_y, 200.0);
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).1, -200.0);
        let thumb = layout.scroll_boxes[0].vbar_thumb().expect("v thumb");
        assert!(
            (thumb.y + thumb.h - 100.0).abs() < 0.01,
            "thumb ends at track end"
        );
    }

    #[test]
    fn scroll_box_carries_dom_path_for_js_sync() {
        let html = "<html><head><style>body{margin:0}\
            .scroller{width:200px;height:100px;overflow:auto}\
            .kid{width:200px;height:300px}\
            </style></head><body>\
            <p>hi</p><div class=\"scroller\" id=\"s\"><div class=\"kid\"></div></div>\
            </body></html>";
        let doc = parse_html(html, "https://example.com/");
        let layout = laid_out_scroll(html, &ScrollState::default());
        assert_eq!(layout.scroll_boxes.len(), 1);
        let b = &layout.scroll_boxes[0];
        // Path addresses the same element the JS realm sees:
        // root children [head, body], body children [p, div#s]
        // (child indices include every node, as in the JS paths).
        let mut found = None;
        fn walk(el: &Element, path: &mut Vec<usize>, found: &mut Option<Vec<usize>>) {
            if el.attr("id") == Some("s") {
                *found = Some(path.clone());
            }
            for (i, child) in el.children.iter().enumerate() {
                if let Node::Element(child) = child {
                    path.push(i);
                    walk(child, path, found);
                    path.pop();
                }
            }
        }
        walk(&doc.root, &mut Vec::new(), &mut found);
        let expected = found.expect("div#s in DOM");
        assert_eq!(b.path, expected);
        assert_eq!(
            layout
                .scroll_box_for_path(&expected)
                .map(|b| b.key.as_str()),
            Some(b.key.as_str())
        );
        assert!(layout.scroll_box_for_path(&[999]).is_none());
    }

    #[test]
    fn overflow_scroll_always_bars_auto_only_on_overflow() {
        // scroll shows bars even when content fits; auto with
        // fitting content records a box but shows no bar;
        // hidden/clip record no box and ignore stored offsets.
        let html = "<html><head><style>body{margin:0}\
            .box{width:200px;height:100px}\
            .kid{width:100px;height:50px;background:red}\
            </style></head><body>\
            <div class=\"box\" style=\"overflow:scroll\"><div class=\"kid\"></div></div>\
            <div class=\"box\" style=\"overflow:auto\"><div class=\"kid\"></div></div>\
            <div class=\"box\" style=\"overflow:hidden\"><div class=\"kid\"></div></div>\
            <div class=\"box\" style=\"overflow:clip\"><div class=\"kid\"></div></div>\
            </body></html>";
        let layout = laid_out_scroll(html, &ScrollState::default());
        assert_eq!(layout.scroll_boxes.len(), 2, "only scroll + auto");
        let (scroll_box, auto_box) = (&layout.scroll_boxes[0], &layout.scroll_boxes[1]);
        assert!(scroll_box.shows_vbar() && scroll_box.shows_hbar());
        assert_eq!(scroll_box.max_y(), 0.0);
        // Fitting content: thumb fills the (corner-shortened) track.
        let thumb = scroll_box.vbar_thumb().expect("v thumb");
        assert_eq!(thumb.h, 100.0 - SCROLLBAR_W);
        assert!(!auto_box.shows_vbar() && !auto_box.shows_hbar());
        assert!(auto_box.vbar_track().is_none() && auto_box.hbar_track().is_none());
    }

    #[test]
    fn overflow_hidden_ignores_scroll_state() {
        // hidden keeps pre-scroll behavior exactly: no box, no
        // translation, even if a stale offset is stored under
        // a guessed key.
        let html = "<html><head><style>body{margin:0}\
            .clip{width:200px;height:100px;overflow:hidden}\
            .kid{width:200px;height:300px;background:red}\
            </style></head><body>\
            <div class=\"clip\"><div class=\"kid\"></div></div>\
            </body></html>";
        let mut state = ScrollState::new();
        state.set("div#4:", 0.0, 80.0);
        let layout = laid_out_scroll(html, &state);
        assert!(layout.scroll_boxes.is_empty());
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).1, 0.0);
    }

    #[test]
    fn overflow_auto_horizontal_and_hit_testing() {
        // Wide relative-shifted kid: 350px extent in a 200px
        // box. Both bars show (visible y computes to auto is
        // not needed here; overflow:auto sets both axes).
        let html = "<html><head><style>body{margin:0}\
            .scroller{width:200px;height:100px;overflow:auto}\
            .kid{position:relative;left:150px;width:200px;height:300px;background:red}\
            </style></head><body>\
            <div class=\"scroller\"><div class=\"kid\"></div></div>\
            </body></html>";
        let layout = laid_out_scroll(html, &ScrollState::default());
        let b = &layout.scroll_boxes[0];
        assert_eq!((b.content_w, b.content_h), (350.0, 300.0));
        assert_eq!((b.max_x(), b.max_y()), (150.0, 200.0));
        assert!(b.shows_vbar() && b.shows_hbar());
        // Tracks shorten at the corner.
        assert_eq!(b.vbar_track().expect("vt").h, 100.0 - SCROLLBAR_W);
        assert_eq!(b.hbar_track().expect("ht").w, 200.0 - SCROLLBAR_W);
        // Hit results: thumb at top of v track, track below it,
        // h thumb at left, track right of it, corner and
        // content miss.
        let (hit_box, hit) = layout.scrollbar_at(193.0, 5.0).expect("v thumb hit");
        assert_eq!(hit, ScrollbarHit::VerticalThumb);
        assert_eq!(hit_box.key, b.key);
        assert_eq!(
            layout.scrollbar_at(193.0, 80.0).map(|(_, h)| h),
            Some(ScrollbarHit::VerticalTrackAfter)
        );
        assert_eq!(
            layout.scrollbar_at(5.0, 93.0).map(|(_, h)| h),
            Some(ScrollbarHit::HorizontalThumb)
        );
        assert_eq!(
            layout.scrollbar_at(180.0, 93.0).map(|(_, h)| h),
            Some(ScrollbarHit::HorizontalTrackAfter)
        );
        assert_eq!(
            layout.scrollbar_at(193.0, 93.0),
            None,
            "corner hits neither"
        );
        assert_eq!(
            layout.scrollbar_at(50.0, 50.0),
            None,
            "content is not a bar"
        );
        assert!(layout.scroll_box_at(50.0, 50.0).is_some());
        assert!(layout.scroll_box_at(250.0, 50.0).is_none());

        // Horizontal offset translates the kid left; track
        // before the thumb appears once scrolled.
        let mut state = ScrollState::new();
        state.set(&b.key, 150.0, 0.0);
        let layout = laid_out_scroll(html, &state);
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).0, 0.0);
        assert_eq!(
            layout.scrollbar_at(5.0, 93.0).map(|(_, h)| h),
            Some(ScrollbarHit::HorizontalTrackBefore)
        );
        let thumb = layout.scroll_boxes[0].hbar_thumb().expect("h thumb");
        assert!((thumb.x + thumb.w - (200.0 - SCROLLBAR_W)).abs() < 0.01);
    }

    #[test]
    fn scrolled_link_hits_move_and_clip() {
        // A link below the fold is not clickable unscrolled;
        // after scrolling it into view its hit box is where it
        // paints, and the previously visible link is gone.
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .scroller{width:200px;height:40px;overflow:auto}\
            .spacer{height:80px}\
            </style></head><body>\
            <div class=\"scroller\"><p><a href=\"/top\">TopLink</a></p>\
            <div class=\"spacer\"></div><p><a href=\"/deep\">DeepLink</a></p></div>\
            </body></html>";
        let layout = laid_out_scroll(html, &ScrollState::default());
        assert_eq!(layout.link_at(5.0, 5.0), Some("https://example.com/top"));
        assert_eq!(layout.link_at(5.0, 35.0), None, "deep link clipped away");
        let key = layout.scroll_boxes[0].key.clone();
        let mut state = ScrollState::new();
        state.set(&key, 0.0, 80.0);
        let layout = laid_out_scroll(html, &state);
        assert_eq!(layout.link_at(5.0, 5.0), None, "top link scrolled out");
        // Deep link baseline was ~80+21.6+16; scrolled by 80
        // its hit box sits around y=21..42, clipped to 40.
        assert_eq!(layout.link_at(5.0, 30.0), Some("https://example.com/deep"));
    }

    #[test]
    fn nested_scroller_moves_with_outer_scroll() {
        // Inner scroller inside an outer scroller: outer
        // offset moves the inner box (and its bar geometry),
        // inner offset still applies to its own content, and
        // the inner box carries the outer clip.
        let html = "<html><head><style>body{margin:0}\
            .outer{width:300px;height:120px;overflow:auto}\
            .spacer{height:60px}\
            .inner{width:200px;height:80px;overflow:auto}\
            .kid{width:200px;height:240px;background:red}\
            .tail{height:200px}\
            </style></head><body>\
            <div class=\"outer\"><div class=\"spacer\"></div>\
            <div class=\"inner\"><div class=\"kid\"></div></div>\
            <div class=\"tail\"></div></div>\
            </body></html>";
        let layout = laid_out_scroll(html, &ScrollState::default());
        assert_eq!(layout.scroll_boxes.len(), 2);
        let inner = layout
            .scroll_boxes
            .iter()
            .find(|b| b.w == 200.0)
            .expect("inner box")
            .clone();
        let outer = layout
            .scroll_boxes
            .iter()
            .find(|b| b.w == 300.0)
            .expect("outer box")
            .clone();
        assert_eq!(inner.y, 60.0);
        assert_eq!(inner.clip, Some(ClipRect::new(0.0, 0.0, 300.0, 120.0)));
        let mut state = ScrollState::new();
        state.set(&outer.key, 0.0, 50.0);
        state.set(&inner.key, 0.0, 30.0);
        let layout = laid_out_scroll(html, &state);
        let inner2 = layout
            .scroll_boxes
            .iter()
            .find(|b| b.w == 200.0)
            .expect("inner box");
        assert_eq!(inner2.y, 10.0, "inner box moved up by outer offset");
        assert_eq!(inner2.scroll_y, 30.0);
        // Kid: natural y 60, minus outer 50, minus inner 30.
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).1, -20.0);
        // Kid clip is the intersection of both padding boxes
        // (inner moved to y=10..90, outer 0..120).
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(0.0, 10.0, 200.0, 80.0))
        );
    }

    #[test]
    fn visible_axis_paired_with_scrollable_computes_to_auto() {
        // overflow-y:auto alone: x computes to auto too, so a
        // wide kid gets a horizontal bar; overflow-x:clip with
        // overflow-y:auto computes x to hidden (axis coupling:
        // clip beside a scrollable axis), so it clips x with
        // no bar and no offset but still scrolls y.
        let html = "<html><head><style>body{margin:0}\
            .a{width:200px;height:100px;overflow-y:auto}\
            .b{width:200px;height:100px;overflow-x:clip;overflow-y:auto}\
            .kid{position:relative;left:150px;width:200px;height:300px;background:red}\
            </style></head><body>\
            <div class=\"a\"><div class=\"kid\"></div></div>\
            <div class=\"b\"><div class=\"kid\"></div></div>\
            </body></html>";
        let layout = laid_out_scroll(html, &ScrollState::default());
        assert_eq!(layout.scroll_boxes.len(), 2);
        assert_eq!(layout.scroll_boxes[0].overflow_x, Overflow::Auto);
        assert!(layout.scroll_boxes[0].shows_hbar());
        assert_eq!(layout.scroll_boxes[1].overflow_x, Overflow::Hidden);
        assert!(!layout.scroll_boxes[1].shows_hbar());
        assert!(layout.scroll_boxes[1].shows_vbar());
        assert_eq!(layout.scroll_boxes[1].max_x(), 150.0, "extent known");
        assert_eq!(
            layout.scroll_boxes[1].scroll_x, 0.0,
            "hidden axis never offsets"
        );
    }

    fn laid_out_vp(html: &str, w: f32, h: f32, state: &ScrollState) -> Layout {
        let doc = parse_html(html, "https://example.com/");
        layout_document_viewport_with_scroll(
            &doc,
            w,
            h,
            1.0,
            &approx_measure,
            &FormState::default(),
            state,
        )
    }

    #[test]
    fn root_overflow_propagation_matrix() {
        use Overflow::{Auto, Clip, Hidden, Scroll, Visible};
        use ViewportOverflowSource::{Body, None as NoSource, Root};
        // (root, body) -> (viewport, source, root_used, body_used)
        let cases: &[(
            Option<(Overflow, Overflow)>,
            Option<(Overflow, Overflow)>,
            (Overflow, Overflow),
            ViewportOverflowSource,
            (Overflow, Overflow),
            (Overflow, Overflow),
        )] = &[
            // Default page: html visible defers to body, whose
            // visible interprets as auto on the viewport.
            (
                Some((Visible, Visible)),
                Some((Visible, Visible)),
                (Auto, Auto),
                Body,
                (Visible, Visible),
                (Visible, Visible),
            ),
            // body overflow hidden locks the viewport.
            (
                Some((Visible, Visible)),
                Some((Hidden, Hidden)),
                (Hidden, Hidden),
                Body,
                (Visible, Visible),
                (Visible, Visible),
            ),
            // One body axis only: the visible partner is auto.
            (
                Some((Visible, Visible)),
                Some((Visible, Scroll)),
                (Auto, Scroll),
                Body,
                (Visible, Visible),
                (Visible, Visible),
            ),
            // body clip interprets as hidden on the viewport.
            (
                Some((Visible, Visible)),
                Some((Clip, Visible)),
                (Hidden, Auto),
                Body,
                (Visible, Visible),
                (Visible, Visible),
            ),
            // html non-visible in either axis wins; body keeps
            // its own values as an ordinary box.
            (
                Some((Hidden, Visible)),
                Some((Auto, Auto)),
                (Hidden, Auto),
                Root,
                (Visible, Visible),
                (Auto, Auto),
            ),
            (
                Some((Visible, Clip)),
                Some((Hidden, Hidden)),
                (Auto, Hidden),
                Root,
                (Visible, Visible),
                (Hidden, Hidden),
            ),
            (
                Some((Clip, Clip)),
                Some((Scroll, Scroll)),
                (Hidden, Hidden),
                Root,
                (Visible, Visible),
                (Scroll, Scroll),
            ),
            (
                Some((Scroll, Visible)),
                Some((Hidden, Hidden)),
                (Scroll, Auto),
                Root,
                (Visible, Visible),
                (Hidden, Hidden),
            ),
            // Axis coupling on the viewport pair itself.
            (
                Some((Clip, Auto)),
                Some((Visible, Visible)),
                (Hidden, Auto),
                Root,
                (Visible, Visible),
                (Visible, Visible),
            ),
            // No body (display:none/absent): root propagates.
            (
                Some((Visible, Visible)),
                None,
                (Auto, Auto),
                Root,
                (Visible, Visible),
                (Visible, Visible),
            ),
            // Fragment body is the root element.
            (
                None,
                Some((Hidden, Visible)),
                (Hidden, Auto),
                Root,
                (Visible, Visible),
                (Visible, Visible),
            ),
            // Nothing to propagate from.
            (
                None,
                None,
                (Auto, Auto),
                NoSource,
                (Visible, Visible),
                (Visible, Visible),
            ),
        ];
        for (root, body, viewport, source, root_used, body_used) in cases {
            let got = propagate_root_overflow(*root, *body, false);
            assert!(!got.body_propagation_disabled);
            assert_eq!(
                (got.viewport_x, got.viewport_y),
                *viewport,
                "viewport for root={root:?} body={body:?}"
            );
            assert_eq!(got.source, *source, "source for {root:?}/{body:?}");
            assert_eq!(got.root_used, *root_used, "root used {root:?}/{body:?}");
            assert_eq!(got.body_used, *body_used, "body used {root:?}/{body:?}");
        }
        // Axis coupling in isolation.
        assert_eq!(effective_overflow(Clip, Auto), (Hidden, Auto));
        assert_eq!(effective_overflow(Auto, Clip), (Auto, Hidden));
        assert_eq!(effective_overflow(Clip, Visible), (Clip, Visible));
        assert_eq!(effective_overflow(Visible, Clip), (Visible, Clip));
        assert_eq!(effective_overflow(Visible, Hidden), (Auto, Hidden));
    }

    #[test]
    fn body_overflow_hidden_locks_viewport() {
        // The modal-lock pattern: body overflow hidden must
        // lock page scroll and clip paint at the viewport,
        // not clip the body box to its own content height.
        let html = "<html><head><style>body{margin:0;overflow:hidden}\
            .kid{width:200px;height:2000px;background:red}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(
            layout.viewport_overflow_source,
            ViewportOverflowSource::Body
        );
        assert_eq!(
            (layout.viewport_overflow_x, layout.viewport_overflow_y),
            (Overflow::Hidden, Overflow::Hidden)
        );
        assert!(layout.scroll_boxes.is_empty(), "body used value is visible");
        assert_eq!(layout.height, 2000.0, "full extent still reported");
        assert_eq!(layout.max_scroll_y(800.0), 0.0, "axis locked");
        assert!(!layout.shows_viewport_vbar(800.0));
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("viewport clip");
        assert!(clip.bottom() <= 800.0 && clip.right() <= 900.0, "{clip:?}");
    }

    #[test]
    fn html_overflow_wins_body_scrolls_as_box() {
        // html hidden propagates; body's own overflow:auto
        // (fixed height) remains a real scroll box inside the
        // locked viewport, with working offsets.
        let html = "<html><head><style>html{overflow:hidden}\
            body{margin:0;height:300px;overflow:auto}\
            .kid{width:200px;height:900px;background:red}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(
            layout.viewport_overflow_source,
            ViewportOverflowSource::Root
        );
        assert_eq!(layout.viewport_overflow_y, Overflow::Hidden);
        assert_eq!(layout.max_scroll_y(800.0), 0.0);
        assert_eq!(layout.scroll_boxes.len(), 1, "body is its own scroller");
        let b = &layout.scroll_boxes[0];
        assert_eq!((b.h, b.max_y()), (300.0, 600.0));
        assert!(b.shows_vbar());
        let mut state = ScrollState::new();
        state.set(&b.key, 0.0, 120.0);
        let layout = laid_out_vp(html, 900.0, 800.0, &state);
        assert_eq!(layout.scroll_boxes[0].scroll_y, 120.0);
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).1, -120.0);
    }

    #[test]
    fn root_scroll_and_clip_viewport_bars() {
        // body overflow-y:scroll: bar shows even though the
        // content fits; x visible interprets as auto.
        let html = "<html><head><style>body{margin:0;overflow-y:scroll}\
            </style></head><body><p>Short</p></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(
            (layout.viewport_overflow_x, layout.viewport_overflow_y),
            (Overflow::Auto, Overflow::Scroll)
        );
        assert!(layout.shows_viewport_vbar(800.0), "scroll always bars");
        assert!(!layout.shows_viewport_hbar(900.0));
        assert_eq!(layout.max_scroll_y(800.0), 0.0, "fits, nothing to scroll");

        // body overflow-x:clip locks horizontal scroll (clip
        // interprets as hidden on the viewport) and clips the
        // wide kid at the viewport edge; y stays auto.
        let html = "<html><head><style>body{margin:0;overflow-x:clip}\
            .kid{width:2000px;height:50px;background:red}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(
            (layout.viewport_overflow_x, layout.viewport_overflow_y),
            (Overflow::Hidden, Overflow::Auto)
        );
        assert_eq!(layout.width, 2000.0, "extent known");
        assert_eq!(layout.max_scroll_x(900.0), 0.0, "x locked");
        assert!(!layout.shows_viewport_hbar(900.0));
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("x clip");
        assert!(clip.right() <= 900.0, "{clip:?}");
        assert!(clip.h > 800.0, "y axis unclipped: {clip:?}");
    }

    #[test]
    fn default_root_auto_scrolls_both_axes() {
        // No overflow anywhere: viewport auto/auto, wide and
        // tall content both reachable, bars only on overflow.
        let html = "<html><head><style>body{margin:0}\
            .kid{width:2000px;height:2000px;background:red}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(
            (layout.viewport_overflow_x, layout.viewport_overflow_y),
            (Overflow::Auto, Overflow::Auto)
        );
        assert_eq!((layout.width, layout.height), (2000.0, 2000.0));
        assert_eq!(layout.max_scroll_x(900.0), 1100.0);
        assert_eq!(layout.max_scroll_y(800.0), 1200.0);
        assert!(layout.shows_viewport_hbar(900.0) && layout.shows_viewport_vbar(800.0));
        assert_eq!(fill_clip(&layout, CssColor::rgb(255, 0, 0)), None);

        // body overflow:auto propagates instead of making the
        // body a second scroller over the page scroll.
        let html = "<html><head><style>body{margin:0;overflow:auto}\
            .kid{width:200px;height:2000px;background:red}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert!(layout.scroll_boxes.is_empty(), "no double scroller");
        assert_eq!(layout.max_scroll_y(800.0), 1200.0);

        // display:none body never propagates its hidden.
        let html = "<html><head><style>body{display:none;overflow:hidden}\
            </style></head><body><p>Gone</p></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(
            layout.viewport_overflow_source,
            ViewportOverflowSource::Root
        );
        assert_eq!(layout.viewport_overflow_y, Overflow::Auto);
    }

    #[test]
    fn contain_parsing_grammar_and_cascade() {
        let parse = Containment::parse;
        assert_eq!(parse("none"), Some(Containment::NONE));
        assert_eq!(parse("initial"), Some(Containment::NONE));
        assert_eq!(parse("unset"), Some(Containment::NONE));
        let strict = parse("strict").unwrap();
        assert!(strict.size && strict.layout && strict.style && strict.paint);
        assert!(!strict.inline_size);
        let content = parse("content").unwrap();
        assert!(!content.size && content.layout && content.style && content.paint);
        let combo = parse("Paint  layout").unwrap();
        assert!(combo.paint && combo.layout && !combo.size && !combo.style);
        assert!(parse("inline-size").unwrap().inline_size);
        // Invalid declarations: unknown, duplicate, size with
        // inline-size, shorthand combined with anything, empty.
        for bad in [
            "",
            "bogus",
            "layout layout",
            "size inline-size",
            "none layout",
            "strict paint",
            "content size",
            "inherit",
        ] {
            assert_eq!(parse(bad), None, "{bad:?} must reject");
        }
        // Cascade: a later invalid declaration drops whole and
        // the earlier value stands; a later valid one wins.
        let mut style = ComputedStyle::default();
        apply_declarations(
            &mut style,
            &parse_declarations("contain: layout paint"),
            &[],
        );
        assert!(style.contain.layout && style.contain.paint);
        apply_declarations(&mut style, &parse_declarations("contain: bogus"), &[]);
        assert!(
            style.contain.layout && style.contain.paint,
            "invalid dropped"
        );
        apply_declarations(&mut style, &parse_declarations("contain: none"), &[]);
        assert_eq!(style.contain, Containment::NONE);
        // Not inherited: a child of a contained parent computes
        // to none.
        let doc = parse_html(
            "<html><head><style>.c{contain:strict}</style></head>\
             <body><div class=\"c\"><p id=\"kid\">x</p></div></body></html>",
            "https://example.com/",
        );
        let body = doc.body();
        let div = body
            .children
            .iter()
            .find_map(|n| match n {
                Node::Element(e) if e.tag == "div" => Some(e),
                _ => None,
            })
            .unwrap();
        let kid = div
            .children
            .iter()
            .find_map(|n| match n {
                Node::Element(e) => Some(e),
                _ => None,
            })
            .unwrap();
        let html = doc.root.find_first("html").unwrap();
        let parent = computed_style(&doc, &[html, body, div], &ComputedStyle::default());
        assert!(parent.contain.size && parent.contain.paint);
        let kid_style = computed_style(&doc, &[html, body, div, kid], &parent);
        assert_eq!(
            kid_style.contain,
            Containment::NONE,
            "contain not inherited"
        );
        // @supports knows the property now.
        assert!(supports_condition("(contain: layout)"));
        assert!(supports_condition("(contain-intrinsic-size: 10px)"));
    }

    fn path_of_id(el: &Element, id: &str, path: &mut Vec<usize>) -> bool {
        if el.attr("id") == Some(id) {
            return true;
        }
        for (index, child) in el.children.iter().enumerate() {
            if let Node::Element(child_el) = child {
                path.push(index);
                if path_of_id(child_el, id, path) {
                    return true;
                }
                path.pop();
            }
        }
        false
    }

    fn computed_of(doc: &Document, id: &str) -> Vec<(String, String)> {
        let mut path = Vec::new();
        assert!(path_of_id(&doc.root, id, &mut path), "no #{id}");
        let (style, parent) = computed_style_at(doc, &path).unwrap();
        serialize_computed_style(&style, &parent)
    }

    fn decl_value<'a>(decls: &'a [(String, String)], name: &str) -> &'a str {
        decls
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or("<absent>")
    }

    #[test]
    fn important_cascade_tiers() {
        // Author !important beats inline normal; inline
        // !important beats author !important; specificity
        // orders inside the author-important tier.
        let doc = parse_html(
            "<html><head><style>\
             #a { color: rgb(1, 1, 1) !important; }\
             p { color: rgb(2, 2, 2) !important; background-color: rgb(3, 3, 3); }\
             #b { color: rgb(4, 4, 4) !important; }\
             </style></head><body>\
             <p id=\"a\" style=\"color: rgb(9, 9, 9)\">a</p>\
             <p id=\"b\" style=\"color: rgb(8, 8, 8) !important\">b</p>\
             <p id=\"c\" style=\"background-color: rgb(7, 7, 7)\">c</p>\
             </body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(1, 1, 1)");
        assert_eq!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(8, 8, 8)");
        // Inline normal still beats author normal.
        assert_eq!(
            decl_value(&computed_of(&doc, "c"), "background-color"),
            "rgb(7, 7, 7)"
        );
        // Same element: author-important custom property wins
        // over inline normal, and var() sees the winning value.
        let doc = parse_html(
            "<html><head><style>\
             p { --brand: rgb(1, 2, 3) !important; color: var(--brand); }\
             </style></head><body>\
             <p id=\"a\" style=\"--brand: rgb(9, 9, 9)\">a</p>\
             </body></html>",
            "https://example.com/",
        );
        let decls = computed_of(&doc, "a");
        assert_eq!(decl_value(&decls, "color"), "rgb(1, 2, 3)");
        assert_eq!(decl_value(&decls, "--brand"), "rgb(1, 2, 3)");
        // Inherited !important loses to the element's own
        // normal declaration (cascade before inheritance).
        let doc = parse_html(
            "<html><head><style>\
             :root { --brand: rgb(1, 2, 3) !important; }\
             p { color: var(--brand); }\
             </style></head><body>\
             <p id=\"a\" style=\"--brand: rgb(9, 9, 9)\">a</p>\
             </body></html>",
            "https://example.com/",
        );
        let decls = computed_of(&doc, "a");
        assert_eq!(decl_value(&decls, "color"), "rgb(9, 9, 9)");
    }

    #[test]
    fn cascade_layers_order_important_and_nesting() {
        // Later layer beats earlier layer regardless of
        // specificity; unlayered author style beats layered.
        let doc = parse_html(
            "<html><head><style>\
             @layer reset, theme;\
             @layer theme { p { color: rgb(2, 0, 0) } }\
             @layer reset { #a { color: rgb(1, 0, 0) } #b { color: rgb(1, 0, 0) } }\
             p#b { color: rgb(3, 0, 0) }\
             </style></head><body><p id=\"a\">a</p><p id=\"b\">b</p></body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(2, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(3, 0, 0)");

        // !important reverses layer order: earliest layer wins,
        // and layered important beats unlayered important, which
        // still beats inline normal; inline important is top.
        let doc = parse_html(
            "<html><head><style>\
             @layer first, second;\
             @layer second { #a { color: rgb(2, 0, 0) !important } }\
             @layer first { p { color: rgb(1, 0, 0) !important } }\
             #a { color: rgb(3, 0, 0) !important }\
             @layer first { #b { color: rgb(4, 0, 0) !important } }\
             </style></head><body>\
             <p id=\"a\" style=\"color: rgb(9, 0, 0)\">a</p>\
             <p id=\"b\" style=\"color: rgb(8, 0, 0) !important\">b</p>\
             </body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(1, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(8, 0, 0)");

        // A later order statement does not reorder layers that
        // already exist; anonymous layers are distinct and take
        // their place in source order.
        let doc = parse_html(
            "<html><head><style>\
             @layer later { p { color: rgb(2, 0, 0) } }\
             @layer earlier { p { color: rgb(1, 0, 0) } }\
             @layer earlier, later;\
             @layer { #b { color: rgb(5, 0, 0) } }\
             @layer { p#b { color: rgb(6, 0, 0) } }\
             </style></head><body><p id=\"a\">a</p><p id=\"b\">b</p></body></html>",
            "https://example.com/",
        );
        // `later` was created first, so it is the earlier layer
        // and `earlier` (created second) wins for normal style.
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(1, 0, 0)");
        // Second anonymous layer beats the first despite lower
        // specificity, and both beat the named layers.
        assert_eq!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(6, 0, 0)");

        // Nested layers: sibling sublayers order by creation;
        // rules directly in a parent layer are unlayered within
        // that parent and beat its sublayers. Dotted names are
        // the same layers as nested blocks.
        let doc = parse_html(
            "<html><head><style>\
             @layer outer {\
               @layer x { p { color: rgb(1, 0, 0) } }\
               @layer y { p { color: rgb(2, 0, 0) } }\
             }\
             @layer outer.y { #b { color: rgb(3, 0, 0) } }\
             @layer outer { #b { color: rgb(4, 0, 0) } }\
             @layer outer.x { #c { color: rgb(5, 0, 0) } }\
             @layer outer { @layer z { #c { color: rgb(6, 0, 0) } } }\
             </style></head><body>\
             <p id=\"a\">a</p><p id=\"b\">b</p><p id=\"c\">c</p></body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(2, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(4, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "c"), "color"), "rgb(6, 0, 0)");

        // @layer inside a style rule (nesting): the layered
        // chunk loses to the unlayered chunk around it.
        let doc = parse_html(
            "<html><head><style>             .a { @layer x { color: rgb(1, 0, 0) } color: rgb(2, 0, 0) }             </style></head><body><p class=\"a\" id=\"a\">a</p></body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(2, 0, 0)");

        // @import after a style rule or layer block is invalid
        // and ignored; after a layer statement it is valid.
        assert_eq!(
            parse_css("p{color:red} @import \"x.css\";").imports.len(),
            0
        );
        assert_eq!(
            parse_css("@layer a { p{color:red} } @import \"x.css\";")
                .imports
                .len(),
            0
        );
        assert_eq!(parse_css("@layer a; @import \"x.css\";").imports.len(), 1);
        assert_eq!(
            parse_css("@import \"x.css\" layer;").imports[0]
                .layer
                .as_ref()
                .map(|l| l.len()),
            Some(1)
        );
        let import = parse_css("@import url(\"x.css\") layer(a.b) supports(display: flex) screen;")
            .imports
            .pop()
            .unwrap();
        assert_eq!(import.href, "x.css");
        assert_eq!(import.layer, Some(vec!["a".to_string(), "b".to_string()]));
        assert_eq!(import.supports.as_deref(), Some("display: flex"));
        assert_eq!(import.media.as_deref(), Some("screen"));

        // Layers compose with @media/@supports and pseudo boxes.
        let doc = parse_html(
            "<html><head><style>\
             @layer a, b;\
             @media (min-width: 100px) { @layer b { p::before { content: \"x\"; color: rgb(2, 0, 0) } } }\
             @layer a { #a::before { color: rgb(1, 0, 0) } }\
             </style></head><body><p id=\"a\">a</p></body></html>",
            "https://example.com/",
        );
        let mut path = Vec::new();
        assert!(path_of_id(&doc.root, "a", &mut path));
        let (before, parent) = pseudo_computed_style_at(&doc, &path, "before").unwrap();
        let before = serialize_computed_style(&before, &parent);
        assert_eq!(decl_value(&before, "color"), "rgb(2, 0, 0)");
    }

    #[test]
    fn selector_escapes_idents_and_forgiving_lists() {
        // Hex escapes (with the optional whitespace terminator),
        // simple escapes, and escaped combinators/space.
        let doc = parse_html(
            "<html><head><style>\
             .\\31 23 { color: rgb(1, 0, 0) }\
             .a\\:b { color: rgb(2, 0, 0) }\
             #a\\ b { color: rgb(3, 0, 0) }\
             \\70  .deep { color: rgb(4, 0, 0) }\
             [data-x=\"\\61 bc\"] { color: rgb(5, 0, 0) }\
             [data-y='a\\'b'] { color: rgb(6, 0, 0) }\
             </style></head><body>\
             <p id=\"a\" class=\"123\">a</p><p id=\"b\" class=\"a:b\">b</p>\
             <p id=\"a b\">c</p><p><span id=\"d\" class=\"deep\">d</span></p>\
             <p id=\"e\" data-x=\"abc\">e</p><p id=\"f\" data-y=\"a'b\">f</p>\
             </body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(1, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(2, 0, 0)");
        assert_eq!(
            decl_value(&computed_of(&doc, "a b"), "color"),
            "rgb(3, 0, 0)"
        );
        assert_eq!(decl_value(&computed_of(&doc, "d"), "color"), "rgb(4, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "e"), "color"), "rgb(5, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "f"), "color"), "rgb(6, 0, 0)");

        // Ident start rules and bad escapes are invalid, never
        // guessed. `--` and `-a` are valid idents.
        for bad in [".123", "#-123", ".-", ".\\\nabc", "123"] {
            assert!(parse_selector(bad).is_none(), "{bad:?} must be invalid");
        }
        for good in [".--", ".-a", ".--x", "#\\31", "p\\:x", ".\\", "#a\\"] {
            assert!(parse_selector(good).is_some(), "{good:?} must parse");
        }
        // Out-of-range / NUL hex escapes become U+FFFD.
        assert!(parse_selector(".\\0 ").is_some());
        assert!(parse_selector(".\\110000 ").is_some());
        assert!(parse_selector(".\\d800 ").is_some());

        // Repeated ids all count for specificity and matching.
        assert_eq!(parse_selector("#a#a").unwrap().specificity, (2, 0, 0));
        let doc = parse_html(
            "<html><head><style>#a#b{color:rgb(1,0,0)} #a#a{color:rgb(2,0,0)}</style></head>\
             <body><p id=\"a\">a</p></body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(2, 0, 0)");

        // :is/:where take forgiving lists; :not/:has do not.
        assert_eq!(
            parse_selector(":is(.x, :bogus-pseudo)")
                .unwrap()
                .specificity,
            (0, 1, 0)
        );
        assert_eq!(
            parse_selector(":where(#a, :bogus-pseudo)")
                .unwrap()
                .specificity,
            (0, 0, 0)
        );
        assert!(parse_selector(":is(:bogus-pseudo)").is_some());
        assert!(parse_selector(":not(.x, :bogus-pseudo)").is_none());
        assert!(parse_selector(":is()").is_none());
        assert!(parse_selector(":where()").is_none());

        // Pseudo-element placement and functional arity.
        for bad in [
            "p::before.x",
            "p::before::after",
            "p::before span",
            "p::before(x)",
            ":root(x)",
            ":not",
            ":hover(x)",
            ":nth-child",
            "p::",
            "p:",
        ] {
            assert!(parse_selector(bad).is_none(), "{bad} must be invalid");
        }
        assert!(parse_selector("p.x::before").is_some());
        assert!(parse_selector("p:before").is_some());
        assert!(parse_selector("p::selection").is_some());

        // Namespace prefixes: *| and | match the no-namespace
        // DOM; a named namespace is valid but never matches.
        let doc = parse_html(
            "<html><head><style>\
             *|p { color: rgb(1, 0, 0) } |p { background-color: rgb(2, 0, 0) }\
             svg|p { color: rgb(3, 0, 0) } [*|data-x] { font-weight: bold }\
             [|data-x] { font-style: italic } [svg|data-x] { color: rgb(4, 0, 0) }\
             *|* { line-height: 2 }\
             </style></head><body><p id=\"a\" data-x=\"1\">a</p></body></html>",
            "https://example.com/",
        );
        let decls = computed_of(&doc, "a");
        assert_eq!(decl_value(&decls, "color"), "rgb(1, 0, 0)");
        assert_eq!(decl_value(&decls, "background-color"), "rgb(2, 0, 0)");
        assert_eq!(decl_value(&decls, "font-weight"), "700");
        assert_eq!(decl_value(&decls, "font-style"), "italic");

        // HTML's case-insensitive attribute-value list vs the
        // default case-sensitive comparison.
        let doc = parse_html(
            "<html><head><style>\
             [type=\"TEXT\"] { color: rgb(1, 0, 0) }\
             [data-x=\"ABC\"] { color: rgb(2, 0, 0) }\
             [data-x=\"ABC\" i] { background-color: rgb(3, 0, 0) }\
             [type=\"text\" s] { font-weight: bold }\
             </style></head><body>\
             <input id=\"a\" type=\"text\" data-x=\"abc\"></body></html>",
            "https://example.com/",
        );
        let decls = computed_of(&doc, "a");
        assert_eq!(decl_value(&decls, "color"), "rgb(1, 0, 0)");
        assert_eq!(decl_value(&decls, "background-color"), "rgb(3, 0, 0)");
        assert_eq!(decl_value(&decls, "font-weight"), "700");

        // Column combinator parses (valid) but has no column
        // context to match in this engine.
        assert!(parse_selector("col || td").is_some());
    }

    #[test]
    fn nth_grammar_of_filter_and_state_pseudos() {
        for good in [
            ":nth-child(+2n-1)",
            ":nth-child(-n+3)",
            ":nth-child(n)",
            ":nth-child(+n)",
            ":nth-child(-n)",
            ":nth-child(2n + 1)",
            ":nth-child( 2n\t+\n1 )",
            ":nth-child(ODD)",
            ":nth-child(-2)",
            ":nth-child(0n+3)",
            ":nth-child(2n of .item)",
            ":nth-last-child(1 of .item, .other)",
        ] {
            assert!(parse_selector(good).is_some(), "{good} must parse");
        }
        for bad in [
            ":nth-child(2 n)",
            ":nth-child(+ 2n)",
            ":nth-child(2n+ +1)",
            ":nth-child(n+-1)",
            ":nth-child(2.5n)",
            ":nth-child(--n)",
            ":nth-child(n+1.5)",
            ":nth-child(of .item)",
            ":nth-child(2n of)",
            ":nth-of-type(2 of .item)",
            ":nth-last-of-type(2 of .item)",
        ] {
            assert!(parse_selector(bad).is_none(), "{bad} must be invalid");
        }
        // Specificity: pseudo-class plus most specific `of` arg.
        assert_eq!(
            parse_selector("li:nth-child(2 of .item)")
                .unwrap()
                .specificity,
            (0, 2, 1)
        );

        let doc = parse_html(
            "<html><head><style>\
             li:nth-child(2 of .item) { color: rgb(1, 0, 0) }\
             li:nth-last-child(1 of .item) { background-color: rgb(2, 0, 0) }\
             li:nth-child(-n+2 of .item) { font-weight: bold }\
             </style></head><body><ul>\
             <li class=\"item\" id=\"a\">a</li><li id=\"b\">b</li>\
             <li class=\"item\" id=\"c\">c</li><li class=\"item\" id=\"d\">d</li>\
             </ul></body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "c"), "color"), "rgb(1, 0, 0)");
        assert_ne!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(1, 0, 0)");
        assert_eq!(
            decl_value(&computed_of(&doc, "d"), "background-color"),
            "rgb(2, 0, 0)"
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "font-weight"), "700");
        assert_eq!(decl_value(&computed_of(&doc, "c"), "font-weight"), "700");
        assert_ne!(decl_value(&computed_of(&doc, "d"), "font-weight"), "700");

        // :lang / :dir inherit through ancestors; :scope is the
        // root in a document stylesheet.
        let doc = parse_html(
            "<html id=\"root\" lang=\"en-US\"><head><style>\
             :lang(en) { color: rgb(1, 0, 0) }\
             :lang(fr, de) { color: rgb(2, 0, 0) }\
             :dir(rtl) { background-color: rgb(3, 0, 0) }\
             :dir(ltr) { font-weight: bold }\
             :scope { background-color: rgb(9, 0, 0) }\
             </style></head><body>\
             <div lang=\"fr\" dir=\"rtl\"><p id=\"a\">a</p></div>\
             <p id=\"b\">b</p></body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(2, 0, 0)");
        assert_eq!(
            decl_value(&computed_of(&doc, "a"), "background-color"),
            "rgb(3, 0, 0)"
        );
        assert_eq!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(1, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "b"), "font-weight"), "700");
        assert_eq!(
            decl_value(&computed_of(&doc, "root"), "background-color"),
            "rgb(9, 0, 0)"
        );
        assert_ne!(
            decl_value(&computed_of(&doc, "b"), "background-color"),
            "rgb(9, 0, 0)"
        );

        // :empty counts whitespace text as content.
        let doc = parse_html(
            "<html><head><style>p:empty{color:rgb(1,0,0)}</style></head><body>\
             <p id=\"a\"></p><p id=\"b\"> </p><p id=\"c\"><span></span></p>\
             </body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(1, 0, 0)");
        assert_ne!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(1, 0, 0)");
        assert_ne!(decl_value(&computed_of(&doc, "c"), "color"), "rgb(1, 0, 0)");

        // Form-state pseudos: fieldset/optgroup disabling (with
        // the first-legend exception), read-write categories,
        // required/optional categories, any-link elements.
        let doc = parse_html(
            "<html><head><style>\
             :disabled { color: rgb(1, 0, 0) }\
             :enabled { background-color: rgb(2, 0, 0) }\
             :read-write { font-weight: bold }\
             :read-only { font-style: italic }\
             :required { line-height: 2 }\
             :optional { text-align: right }\
             :any-link { color: rgb(3, 0, 0) }\
             </style></head><body>\
             <fieldset disabled><legend><input id=\"a\"></legend>\
             <input id=\"b\"><button id=\"c\">c</button></fieldset>\
             <select id=\"d\"><optgroup disabled><option id=\"e\">e</option></optgroup>\
             <option id=\"f\">f</option></select>\
             <input id=\"g\" required><input id=\"h\" readonly>\
             <div id=\"i\" contenteditable>i</div><div id=\"j\">j</div>\
             <a id=\"k\" href=\"/x\">k</a><area id=\"l\" href=\"/y\">\
             <input id=\"m\" type=\"hidden\" required>\
             </body></html>",
            "https://example.com/",
        );
        // First legend's control stays enabled.
        assert_eq!(
            decl_value(&computed_of(&doc, "a"), "background-color"),
            "rgb(2, 0, 0)"
        );
        assert_eq!(decl_value(&computed_of(&doc, "b"), "color"), "rgb(1, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "c"), "color"), "rgb(1, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "e"), "color"), "rgb(1, 0, 0)");
        assert_eq!(
            decl_value(&computed_of(&doc, "f"), "background-color"),
            "rgb(2, 0, 0)"
        );
        assert_eq!(decl_value(&computed_of(&doc, "g"), "font-weight"), "700");
        assert_eq!(decl_value(&computed_of(&doc, "g"), "line-height"), "32px");
        assert_eq!(decl_value(&computed_of(&doc, "h"), "font-style"), "italic");
        assert_eq!(decl_value(&computed_of(&doc, "i"), "font-weight"), "700");
        assert_eq!(decl_value(&computed_of(&doc, "j"), "font-style"), "italic");
        assert_eq!(decl_value(&computed_of(&doc, "k"), "color"), "rgb(3, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "l"), "color"), "rgb(3, 0, 0)");
        assert_ne!(decl_value(&computed_of(&doc, "m"), "line-height"), "32px");
        assert_ne!(decl_value(&computed_of(&doc, "j"), "text-align"), "right");
    }

    #[test]
    fn hostile_stylesheet_recovery_and_nesting() {
        // EOF closes open blocks; stray braces/semicolons and
        // CDO/CDC are skipped; an invalid selector anywhere in a
        // list drops the whole rule but not its neighbours.
        let sheet = parse_css(
            "} ; <!-- --> p { color: rgb(1,0,0) } \
             p, :bogus-pseudo { color: rgb(2,0,0) } \
             span,, em { color: rgb(3,0,0) } \
             q { color: rgb(4,0,0)",
        );
        assert_eq!(sheet.rules.len(), 2, "{:?}", sheet.rules);
        let doc = parse_html(
            "<html><head><style>} p{color:rgb(1,0,0)} p,:bogus{color:rgb(2,0,0)}</style></head>\
             <body><p id=\"a\">a</p></body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(1, 0, 0)");

        // Unknown at-rules with lookalike names are skipped
        // whole; unterminated comments/strings do not eat
        // earlier rules or panic.
        let sheet = parse_css(
            "@layerx { p { color: rgb(1,0,0) } } @mediax { p { color: rgb(2,0,0) } } \
             p { color: rgb(3,0,0) } /* unterminated",
        );
        assert_eq!(sheet.rules.len(), 1);
        let sheet = parse_css("p { content: \"/*\"; color: rgb(1,0,0) } q { color: rgb(2,0,0) }");
        assert_eq!(sheet.rules.len(), 2);
        let sheet = parse_css("p { content: \"unterminated; color: rgb(1,0,0) }");
        let _ = sheet.rules.len();

        // Declaration recovery and !important syntax variants.
        let decls = parse_declarations_full(
            "color; color: rgb(1,0,0); bogus; background-color: rgb(2,0,0) !  important ; \
             width: 10px !important junk; height: 5px !\tIMPORTANT; \
             123color: red; --x: rgb(3,0,0) ! important",
        );
        let get = |name: &str| decls.iter().find(|d| d.name == name);
        assert_eq!(get("color").unwrap().value, "rgb(1,0,0)");
        assert!(get("background-color").unwrap().important);
        assert!(get("width").is_none(), "trailing junk drops declaration");
        assert!(get("height").unwrap().important);
        assert!(get("--x").unwrap().important);
        assert_eq!(decls.len(), 4, "{decls:?}");

        // Comments are token boundaries, not whitespace:
        // `.a/**/.b` is one compound, and comments work in
        // inline styles and JS-facing selectors too.
        let sheet = parse_css(".a/**/.b { color: rgb(1,0,0) } div/**/p { color: rgb(2,0,0) }");
        assert_eq!(sheet.rules.len(), 2);
        assert_eq!(sheet.rules[0].selector.parts.len(), 1);
        assert_eq!(sheet.rules[0].selector.parts[0].classes.len(), 2);
        assert!(parse_selector("div /*x*/ > p").is_some());
        let decls = parse_declarations_full("color /*x*/ : /*y*/ rgb(1,0,0)");
        assert_eq!(decls.len(), 1);
        assert_eq!(decls[0].value, "rgb(1,0,0)");

        // Huge at-rule nesting is capped, never a stack
        // overflow, and a following rule still parses.
        let deep = format!(
            "{}p {{ color: rgb(1,0,0) }}{} q {{ color: rgb(2,0,0) }}",
            "@media (min-width: 1px) { ".repeat(500),
            "}".repeat(500)
        );
        let sheet = parse_css(&deep);
        assert!(sheet
            .rules
            .iter()
            .any(|r| r.declarations.iter().any(|(_, v)| v.contains("rgb(2"))));
        let deep_layer = format!(
            "{}p {{ color: rgb(1,0,0) }}{}",
            "@layer a { ".repeat(500),
            "}".repeat(500)
        );
        let _ = parse_css(&deep_layer).rules.len();

        // CSS nesting: implicit descendant, &, leading
        // combinator, nested conditional rules, and source
        // order of declaration chunks around nested rules.
        let doc = parse_html(
            "<html><head><style>\
             .card { color: rgb(1, 0, 0); \
               .title { color: rgb(2, 0, 0) } \
               > .direct { color: rgb(3, 0, 0) } \
               &.hot { background-color: rgb(4, 0, 0) } \
               @media (min-width: 100px) { font-weight: bold; .title { font-style: italic } } \
             }\
             .a { & { color: rgb(5, 0, 0) } color: rgb(6, 0, 0) }\
             #x, .y { .z { color: rgb(7, 0, 0) } }\
             .y .z { color: rgb(8, 0, 0) }\
             </style></head><body>\
             <div class=\"card hot\" id=\"card\"><p class=\"title\" id=\"t\">t</p>\
             <span><p class=\"direct\" id=\"nested-direct\">n</p></span>\
             <p class=\"direct\" id=\"direct\">d</p></div>\
             <p class=\"a\" id=\"a\">a</p>\
             <div class=\"y\"><p class=\"z\" id=\"z\">z</p></div>\
             </body></html>",
            "https://example.com/",
        );
        assert_eq!(decl_value(&computed_of(&doc, "t"), "color"), "rgb(2, 0, 0)");
        assert_eq!(decl_value(&computed_of(&doc, "t"), "font-style"), "italic");
        assert_eq!(
            decl_value(&computed_of(&doc, "direct"), "color"),
            "rgb(3, 0, 0)"
        );
        assert_ne!(
            decl_value(&computed_of(&doc, "nested-direct"), "color"),
            "rgb(3, 0, 0)"
        );
        assert_eq!(
            decl_value(&computed_of(&doc, "card"), "background-color"),
            "rgb(4, 0, 0)"
        );
        assert_eq!(decl_value(&computed_of(&doc, "card"), "font-weight"), "700");
        assert_eq!(decl_value(&computed_of(&doc, "a"), "color"), "rgb(6, 0, 0)");
        // & is :is(parent list): max parent specificity (the id)
        // beats the later plain descendant rule.
        assert_eq!(decl_value(&computed_of(&doc, "z"), "color"), "rgb(7, 0, 0)");
    }

    #[test]
    fn computed_style_serialization_and_pseudo() {
        let doc = parse_html(
            "<html><head><style>\
             body { color: rgb(10, 20, 30); font-size: 20px; }\
             #a { margin: 1px 2px; width: 50%; opacity: 0.5;\
                  visibility: hidden; }\
             #a::before { content: \"x\"; color: rgb(1, 1, 1) !important; }\
             #a::after { color: rgb(2, 2, 2); }\
             </style></head><body><p id=\"a\">a</p></body></html>",
            "https://example.com/",
        );
        let decls = computed_of(&doc, "a");
        // Inherited from body, not the old hardcoded defaults.
        assert_eq!(decl_value(&decls, "color"), "rgb(10, 20, 30)");
        assert_eq!(decl_value(&decls, "font-size"), "20px");
        assert_eq!(decl_value(&decls, "display"), "block");
        assert_eq!(decl_value(&decls, "margin-top"), "1px");
        assert_eq!(decl_value(&decls, "margin-right"), "2px");
        assert_eq!(decl_value(&decls, "width"), "50%");
        assert_eq!(decl_value(&decls, "opacity"), "0.5");
        assert_eq!(decl_value(&decls, "visibility"), "hidden");
        // Unmodeled properties are absent, not fabricated.
        assert_eq!(decl_value(&decls, "transform"), "<absent>");

        let mut path = Vec::new();
        assert!(path_of_id(&doc.root, "a", &mut path));
        let (before, parent) = pseudo_computed_style_at(&doc, &path, "before").unwrap();
        let before = serialize_computed_style(&before, &parent);
        assert_eq!(decl_value(&before, "content"), "\"x\"");
        assert_eq!(decl_value(&before, "color"), "rgb(1, 1, 1)");
        // Pseudo with no content still reports its style.
        let (after, parent) = pseudo_computed_style_at(&doc, &path, "after").unwrap();
        let after = serialize_computed_style(&after, &parent);
        assert_eq!(decl_value(&after, "color"), "rgb(2, 2, 2)");
        assert_eq!(decl_value(&after, "content"), "normal");
        assert!(pseudo_computed_style_at(&doc, &path, "marker").is_none());
        assert!(computed_style_at(&doc, &[99]).is_none());
    }

    #[test]
    fn visibility_visible_restores_display() {
        // A higher-tier visibility:visible undoes the
        // display:none mapping of an earlier hidden.
        let doc = parse_html(
            "<html><head><style>\
             #a { visibility: hidden; }\
             #b { visibility: hidden; display: flex; }\
             </style></head><body>\
             <p id=\"a\" style=\"visibility: visible\">a</p>\
             <p id=\"b\">b</p>\
             </body></html>",
            "https://example.com/",
        );
        let a = computed_of(&doc, "a");
        assert_eq!(decl_value(&a, "visibility"), "visible");
        assert_eq!(decl_value(&a, "display"), "block");
        // Authored display after hidden wins outright; the
        // visibility flag still reports hidden.
        let b = computed_of(&doc, "b");
        assert_eq!(decl_value(&b, "visibility"), "hidden");
        assert_eq!(decl_value(&b, "display"), "flex");
    }

    #[test]
    fn custom_properties_var_substitution_and_cycles() {
        // Direct cascade: definition order does not matter,
        // names are case-sensitive, fallbacks nest, and a
        // multi-token value substitutes into a shorthand.
        let mut style = ComputedStyle::default();
        apply_declarations(
            &mut style,
            &parse_declarations(
                "color: var(--Brand); --brand: rgb(9, 9, 9); \
                 --Brand: rgb(1, 2, 3); --pad: 4px 8px; \
                 margin: var(--pad); \
                 background-color: var(--missing, var(--also-missing, rgb(4, 5, 6))); \
                 width: VAR(--w, 120px)",
            ),
            &[],
        );
        assert_eq!(style.color, CssColor::rgb(1, 2, 3), "case-sensitive name");
        assert_eq!(style.margin, [4.0, 8.0, 4.0, 8.0]);
        assert_eq!(style.background, Some(CssColor::rgb(4, 5, 6)));
        assert_eq!(style.width, Some(120.0), "VAR() is var()");

        // A bare unresolvable var() is invalid at
        // computed-value time: the property unsets and the
        // earlier cascaded declaration does not revive.
        let mut style = ComputedStyle {
            color: CssColor::rgb(7, 7, 7),
            ..ComputedStyle::default()
        };
        apply_declarations(
            &mut style,
            &parse_declarations("color: rgb(200, 0, 0); color: var(--nope)"),
            &[],
        );
        assert_eq!(
            style.color,
            CssColor::rgb(7, 7, 7),
            "IACVT unsets to inherited, red does not revive"
        );
        // Empty custom value and empty fallback substitute to
        // nothing, which is likewise IACVT for color.
        let mut style = ComputedStyle {
            color: CssColor::rgb(7, 7, 7),
            ..ComputedStyle::default()
        };
        apply_declarations(
            &mut style,
            &parse_declarations("--e:; color: rgb(200, 0, 0); color: var(--e)"),
            &[],
        );
        assert_eq!(style.color, CssColor::rgb(7, 7, 7));
        // Malformed var() is IACVT, not a literal.
        let mut style = ComputedStyle {
            color: CssColor::rgb(7, 7, 7),
            ..ComputedStyle::default()
        };
        apply_declarations(
            &mut style,
            &parse_declarations("color: rgb(200, 0, 0); color: var(brand)"),
            &[],
        );
        assert_eq!(style.color, CssColor::rgb(7, 7, 7));
        // A quoted var( is text.
        let mut style = ComputedStyle::default();
        apply_declarations(
            &mut style,
            &parse_declarations("--x: serif; font-family: \"var(--x)\""),
            &[],
        );
        assert_eq!(style.font_family, vec!["var(--x)".to_string()]);

        // Cycles: every member is guaranteed-invalid even
        // with fallbacks inside the cycle; a fallback at the
        // use site still rescues.
        let mut style = ComputedStyle::default();
        apply_declarations(
            &mut style,
            &parse_declarations(
                "--a: var(--b, rgb(1, 1, 1)); --b: var(--a, rgb(2, 2, 2)); \
                 --self: var(--self, rgb(3, 3, 3)); \
                 color: var(--a, rgb(10, 20, 30)); \
                 background-color: var(--self, rgb(40, 50, 60))",
            ),
            &[],
        );
        assert_eq!(style.color, CssColor::rgb(10, 20, 30));
        assert_eq!(style.background, Some(CssColor::rgb(40, 50, 60)));
        let lookup = |n: &str| {
            style
                .custom_properties
                .iter()
                .find(|(p, _)| p == n)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(lookup("--a"), Some(None), "cycle member invalid");
        assert_eq!(lookup("--b"), Some(None), "cycle member invalid");
        assert_eq!(lookup("--self"), Some(None), "self cycle invalid");

        // Keywords: initial is guaranteed-invalid, inherit /
        // unset take the parent's computed value.
        let inherited = vec![("--c".to_string(), Some("rgb(11, 22, 33)".to_string()))];
        let mut style = ComputedStyle {
            custom_properties: inherited.clone(),
            ..ComputedStyle::default()
        };
        apply_declarations(
            &mut style,
            &parse_declarations(
                "--c: rgb(99, 99, 99); --c: inherit; \
                 --d: initial; color: var(--c); \
                 background-color: var(--d, rgb(1, 1, 1))",
            ),
            &inherited,
        );
        assert_eq!(style.color, CssColor::rgb(11, 22, 33));
        assert_eq!(style.background, Some(CssColor::rgb(1, 1, 1)));

        // Doubling chains hit the output cap and go invalid
        // instead of expanding without bound.
        let mut decls = String::from("--a0: xxxxxxxx;");
        for i in 1..16 {
            decls.push_str(&format!("--a{i}: var(--a{}) var(--a{});", i - 1, i - 1));
        }
        decls.push_str("color: var(--a15, rgb(5, 5, 5))");
        let mut style = ComputedStyle::default();
        apply_declarations(&mut style, &parse_declarations(&decls), &[]);
        assert_eq!(style.color, CssColor::rgb(5, 5, 5), "cap -> fallback");

        // @supports knows custom properties and var() values.
        assert!(supports_condition("(--brand: red)"));
        assert!(supports_condition("(color: var(--brand))"));
    }

    #[test]
    fn custom_properties_inherit_resolved_values() {
        // :root defines, descendants inherit; a child override
        // applies to its subtree. An inherited --a: var(--b)
        // keeps the value resolved where it was declared, so
        // the child's --b override does not rewrite it.
        let doc = parse_html(
            "<html><head><style>\
             :root { --b: rgb(255, 0, 0); --a: var(--b); --w: 90px; }\
             .kid { --b: rgb(0, 0, 255); color: var(--a); \
                    background-color: var(--b); width: var(--w); }\
             .late { color: var(--c); } .late { --c: rgb(0, 128, 0); }\
             </style></head><body>\
             <div class=\"kid\">x</div><p class=\"late\">y</p>\
             </body></html>",
            "https://example.com/",
        );
        let html = doc.root.find_first("html").unwrap();
        let body = doc.body();
        let root_style = computed_style(&doc, &[html], &ComputedStyle::default());
        let body_style = computed_style(&doc, &[html, body], &root_style);
        let kid = body
            .children
            .iter()
            .find_map(|n| match n {
                Node::Element(e) if e.tag == "div" => Some(e),
                _ => None,
            })
            .unwrap();
        let kid_style = computed_style(&doc, &[html, body, kid], &body_style);
        assert_eq!(
            kid_style.color,
            CssColor::rgb(255, 0, 0),
            "inherited --a resolved at :root"
        );
        assert_eq!(kid_style.background, Some(CssColor::rgb(0, 0, 255)));
        assert_eq!(kid_style.width, Some(90.0), "inherited --w");
        let late = body
            .children
            .iter()
            .find_map(|n| match n {
                Node::Element(e) if e.tag == "p" => Some(e),
                _ => None,
            })
            .unwrap();
        let late_style = computed_style(&doc, &[html, body, late], &body_style);
        assert_eq!(
            late_style.color,
            CssColor::rgb(0, 128, 0),
            "later rule defines the var an earlier rule uses"
        );

        // Layout/paint integration: themed box via variables,
        // dark-scheme override through @media.
        let layout = laid_out_vp(
            "<html><head><style>body{margin:0}\
             :root{--brand:rgb(18,52,86);--box:140px}\
             .card{background:var(--brand);width:var(--box);height:40px;\
                   border:var(--edge, 3px) solid var(--brand)}\
             </style></head><body><div class=\"card\"></div></body></html>",
            900.0,
            800.0,
            &ScrollState::default(),
        );
        let fill = layout.items.iter().find_map(|p| match p {
            Paint::Fill { w, color, .. } if *color == CssColor::rgb(18, 52, 86) => Some(*w),
            _ => None,
        });
        assert_eq!(fill, Some(146.0), "140px width + 3px borders");
    }

    #[test]
    fn calc_math_functions_in_declarations() {
        // Evaluator: arithmetic, nesting, units, type rules.
        assert_eq!(parse_length("calc(10px + 2 * 3px)", 16.0), Some(16.0));
        assert_eq!(parse_length("calc((10px + 6px) / 2)", 16.0), Some(8.0));
        assert_eq!(parse_length("calc(1rem + 0.5em)", 20.0), Some(26.0));
        assert_eq!(parse_length("calc(1in - 24px)", 16.0), Some(72.0));
        assert_eq!(parse_length("calc(-1 * 4px)", 16.0), Some(-4.0));
        assert_eq!(
            parse_length("min(300px, calc(180px + 60px))", 16.0),
            Some(240.0)
        );
        assert_eq!(parse_length("max(10px, 2rem, 12px)", 16.0), Some(32.0));
        assert_eq!(parse_length("clamp(220px, 34vw, 520px)", 16.0), Some(408.0));
        assert_eq!(parse_length("clamp(220px, 10vw, 520px)", 16.0), Some(220.0));
        // Mixed length-percentage stays split until layout.
        assert_eq!(
            parse_length_pct("calc(100% - 240px)", 16.0),
            Some((-240.0, 100.0))
        );
        assert_eq!(
            parse_length_pct("calc((50% + 10px) * 2)", 16.0),
            Some((20.0, 100.0))
        );
        // A percentage that cancels resolves even with no basis.
        assert_eq!(parse_length("calc(50% - 50% + 10px)", 16.0), Some(10.0));
        // Same-percentage min() ordering is basis-independent.
        assert_eq!(
            parse_length_pct("min(calc(50% - 10px), calc(50% + 10px))", 16.0),
            Some((-10.0, 50.0))
        );
        // Type errors and malformed sums are invalid, never
        // coerced or approximated.
        for bad in [
            "calc(1px + 2)",    // length + number
            "calc(2px * 3px)",  // length * length
            "calc(10px / 2px)", // divide by a length
            "calc(10px / 0)",   // divide by zero
            "calc(100%-20px)",  // + / - need whitespace
            "calc(100% -20px)",
            "calc (10px)",     // function token has no space
            "calc(10px) 20px", // trailing token
            "calc(10)",        // a number is not a length
            "calc(10vh)",      // no viewport-height basis here
            "min(50%, 200px)", // ordering needs the basis
            "clamp(200px, 50%, 600px)",
            "calc(10px + )",
            "calc()",
        ] {
            assert_eq!(parse_length_pct(bad, 16.0), None, "{bad}");
        }
        // Depth cap: deeply nested calc() is invalid, not a
        // stack overflow.
        let deep = format!("calc({}1px{})", "(".repeat(64), ")".repeat(64));
        assert_eq!(parse_length(&deep, 16.0), None);

        // Declarations: width/offset/flex-basis keep both
        // components; shorthands keep calc() tokens whole;
        // var() substitutes into the sum.
        let mut style = ComputedStyle::default();
        apply_declarations(
            &mut style,
            &parse_declarations(
                "--sidebar: 180px; width: calc(100% - var(--sidebar)); \
                 left: calc(50% - 90px); flex-basis: calc(33% - 8px); \
                 margin: calc(2 * 5px) calc(1rem + 4px); \
                 padding: calc(0.5rem + 6px); gap: calc(8px + 4px) 6px; \
                 border: calc(1px + 1px) solid red; \
                 border-radius: calc(6px + 6px) / calc(20px / 2); \
                 font-size: calc(1rem + 2px); line-height: calc(100% + 50%)",
            ),
            &[],
        );
        assert_eq!((style.width, style.width_pct), (Some(-180.0), Some(100.0)));
        assert_eq!(style.used_width(900.0), Some(720.0));
        assert_eq!(
            style.offsets[3],
            Some(Offset::Calc {
                px: -90.0,
                pct: 50.0
            })
        );
        assert_eq!(style.offsets[3].unwrap().resolve(900.0), 360.0);
        assert_eq!(style.used_flex_basis(900.0), Some(289.0));
        assert_eq!(style.margin, [10.0, 20.0, 10.0, 20.0]);
        assert_eq!(style.padding, [14.0, 14.0, 14.0, 14.0]);
        assert_eq!((style.gap_row, style.gap_col), (12.0, 6.0));
        assert_eq!(style.border_width, 2.0);
        assert_eq!(
            style.border_radius.corners[0],
            (RadiusValue::Px(12.0), RadiusValue::Px(10.0))
        );
        assert_eq!(style.font_size, 18.0);
        assert_eq!(style.line_height, 1.5);

        // inset shorthand with a mixed sum; plain values keep
        // their pre-calc representation.
        let mut style = ComputedStyle::default();
        apply_declarations(
            &mut style,
            &parse_declarations("inset: calc(10% + 5px) 20px; width: 50%"),
            &[],
        );
        assert_eq!(style.offsets[0], Some(Offset::Calc { px: 5.0, pct: 10.0 }));
        assert_eq!(style.offsets[1], Some(Offset::Px(20.0)));
        assert_eq!((style.width, style.width_pct), (None, Some(50.0)));
        // A mixed sum resolving below zero clamps at zero.
        style.width = Some(-500.0);
        style.width_pct = Some(10.0);
        assert_eq!(style.used_width(900.0), Some(0.0));
        // Height percentages are recorded, not resolved: the
        // px part of a mixed sum must not size the box alone.
        let mut style = ComputedStyle::default();
        apply_declarations(
            &mut style,
            &parse_declarations("height: calc(100% - 10px)"),
            &[],
        );
        assert_eq!((style.height, style.height_pct), (None, Some(100.0)));
        apply_declarations(
            &mut style,
            &parse_declarations("height: calc(40px + 10px)"),
            &[],
        );
        assert_eq!((style.height, style.height_pct), (Some(50.0), None));

        // Grid tracks: calc() token with spaces, pure-percentage
        // calc(), and a minmax() whose upper bound contains a
        // nested comma.
        assert_eq!(
            parse_tracks("calc(120px + 40px) calc(25% + 0px) 1fr", 16.0),
            vec![
                TrackSize::Px(160.0),
                TrackSize::Pct(25.0),
                TrackSize::Fr(1.0)
            ]
        );
        assert_eq!(
            parse_tracks("minmax(100px, min(300px, 240px)) 1fr", 16.0),
            vec![TrackSize::Px(240.0), TrackSize::Fr(1.0)]
        );

        // Layout: a mixed width resolves against the containing
        // block (900px viewport, body margin 0), and a relative
        // calc() offset shifts the painted box.
        let layout = laid_out_vp(
            "<html><head><style>body{margin:0}\
             .a{width:calc(100% - 200px);height:40px;background:rgb(18,52,86)}\
             .b{position:relative;left:calc(50% - 50px);width:100px;height:40px;\
                background:rgb(86,52,18)}\
             </style></head><body><div class=\"a\"></div><div class=\"b\"></div></body></html>",
            900.0,
            800.0,
            &ScrollState::default(),
        );
        let a = layout.items.iter().find_map(|p| match p {
            Paint::Fill { w, color, .. } if *color == CssColor::rgb(18, 52, 86) => Some(*w),
            _ => None,
        });
        assert_eq!(a, Some(700.0), "calc(100% - 200px) of 900px");
        let b = layout.items.iter().find_map(|p| match p {
            Paint::Fill { x, color, .. } if *color == CssColor::rgb(86, 52, 18) => Some(*x),
            _ => None,
        });
        assert_eq!(b, Some(400.0), "left: calc(50% - 50px) of 900px");
    }

    // ---- CSS var()/calc()/border-radius reference fixtures (#762) ----
    //
    // Each fixture is a small inline page laid out through the real
    // cascade (`parse_html` -> `computed_style_at` / layout). Expected
    // values are derived by hand in the comment next to each case.
    // Unless stated otherwise the page has `body{margin:0}` and a
    // 400px-wide `.c` container, so percentages resolve against 400px
    // and the 900x800 viewport only matters where vw is tested.

    fn fixture_page(css: &str, body: &str) -> String {
        format!(
            "<html><head><style>body{{margin:0}}.c{{width:400px}}{css}</style></head>\
             <body>{body}</body></html>"
        )
    }

    fn fixture_style(html: &str, id: &str) -> ComputedStyle {
        let doc = parse_html(html, "https://example.com/");
        let mut path = Vec::new();
        assert!(path_of_id(&doc.root, id, &mut path), "no #{id}");
        computed_style_at(&doc, &path).expect("element path").0
    }

    /// Border box and radii of the first background fill in `color`.
    fn fixture_fill(html: &str, color: CssColor) -> (f32, f32, f32, f32, CornerRadii) {
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Fill {
                    x,
                    y,
                    w,
                    h,
                    color: c,
                    radii,
                    ..
                } if *c == color => Some((*x, *y, *w, *h, *radii)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("fill {color:?}"))
    }

    const FIX_RED: CssColor = CssColor::rgb(200, 0, 0);

    fn fixture_width(css: &str) -> f32 {
        let html = fixture_page(
            &format!("#k{{height:10px;background:rgb(200,0,0);{css}}}"),
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        fixture_fill(&html, FIX_RED).2
    }

    #[test]
    fn var_fixture_fallback_used_when_undefined() {
        // --w is never defined, so var(--w, 120px) takes the
        // fallback: width 120px.
        assert_eq!(fixture_width("width:var(--w, 120px)"), 120.0);
        // A defined value wins over the fallback: 250px.
        assert_eq!(fixture_width("--w:250px;width:var(--w, 120px)"), 250.0);
    }

    #[test]
    fn var_fixture_fallback_keeps_commas_and_nests() {
        // The fallback is everything after the first comma, so a
        // comma list survives: font-family "Fira Sans", serif.
        // Nested fallbacks: --m and --m2 are undefined, so margin
        // becomes 4px 8px -> [top 4, right 8, bottom 4, left 8].
        let html = fixture_page(
            "#k{font-family:var(--f, \"Fira Sans\", serif);\
             margin:var(--m, var(--m2, 4px 8px))}",
            "<div class=\"c\"><div id=\"k\">x</div></div>",
        );
        let style = fixture_style(&html, "k");
        assert_eq!(
            style.font_family,
            vec!["Fira Sans".to_string(), "serif".to_string()]
        );
        assert_eq!(style.margin, [4.0, 8.0, 4.0, 8.0]);
    }

    #[test]
    fn var_fixture_inherits_and_nearest_override_wins() {
        // :root sets --w:300px; .mid overrides it to 200px. #in sits
        // inside .mid and inherits 200px; #out only sees :root's
        // 300px. Both are inside a 400px container.
        let html = fixture_page(
            ":root{--w:300px}.mid{--w:200px}\
             #in{width:var(--w);height:10px;background:rgb(200,0,0)}\
             #out{width:var(--w);height:10px;background:rgb(0,0,200)}",
            "<div class=\"c\"><div class=\"mid\"><div id=\"in\"></div></div>\
             <div id=\"out\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, FIX_RED).2, 200.0);
        assert_eq!(fixture_fill(&html, CssColor::rgb(0, 0, 200)).2, 300.0);
    }

    #[test]
    fn var_fixture_inherited_calc_resolves_percent_at_use_site() {
        // .c declares --inner: calc(100% - var(--gap)) with --gap 20px
        // from :root, so the inherited token stream is
        // calc(100% - 20px). #k overriding --gap to 100px does not
        // rewrite it (substitution happened on .c). The percentage
        // resolves where width is used: #k's containing block is
        // the 400px .c, so 400 - 20 = 380px.
        let html = fixture_page(
            ":root{--gap:20px}.c{--inner:calc(100% - var(--gap))}\
             #k{--gap:100px;width:var(--inner);height:10px;background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, FIX_RED).2, 380.0);
    }

    #[test]
    fn var_fixture_two_cycle_takes_use_site_fallback() {
        // --a -> --b -> --a is a cycle, so both are
        // guaranteed-invalid (CSS Variables 1 section 2.3) and
        // var(--a, 150px) falls back to 150px.
        assert_eq!(
            fixture_width("--a:var(--b);--b:var(--a);width:var(--a, 150px)"),
            150.0
        );
    }

    #[test]
    fn var_fixture_cycle_without_fallback_is_invalid_at_computed_value_time() {
        // .k gives width 100px and color rgb(200,0,0), then #k (higher
        // specificity) uses the cyclic --a with no fallback. The
        // declarations are invalid at computed-value time, which acts
        // as `unset`: width (not inherited) -> initial auto, so the
        // box fills the 400px container; color (inherited) -> the
        // parent's rgb(0,0,200). The earlier .k values must not
        // come back.
        let html = fixture_page(
            ".c{color:rgb(0,0,200)}\
             .k{width:100px;color:rgb(200,0,0);height:10px;background:rgb(0,200,0)}\
             #k{--a:var(--b);--b:var(--a);width:var(--a);color:var(--a)}",
            "<div class=\"c\"><div class=\"k\" id=\"k\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, CssColor::rgb(0, 200, 0)).2, 400.0);
        let style = fixture_style(&html, "k");
        assert_eq!(style.color, CssColor::rgb(0, 0, 200));
        assert_eq!((style.width, style.width_pct), (None, None));
    }

    #[test]
    fn var_fixture_self_reference_is_a_cycle_even_when_inherited() {
        // .c defines --n:10px. #k redeclares --n: calc(var(--n) + 5px).
        // The var(--n) refers to #k's own --n, not the inherited one,
        // so this is a self-cycle: --n is guaranteed-invalid on #k
        // and width: var(--n, 77px) takes the fallback 77px, not
        // 10 + 5 = 15px.
        let html = fixture_page(
            ".c{--n:10px}\
             #k{--n:calc(var(--n) + 5px);width:var(--n, 77px);height:10px;\
             background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, FIX_RED).2, 77.0);
    }

    #[test]
    fn var_fixture_cycle_inherits_as_guaranteed_invalid() {
        // The cycle lives on .c, so .c's --a is guaranteed-invalid and
        // that is what #k inherits: var(--a, 33px) -> 33px.
        // #k2 redefines --a:50px itself, which breaks nothing and
        // wins: 50px.
        let html = fixture_page(
            ".c{--a:var(--b);--b:var(--a)}\
             #k{width:var(--a, 33px);height:10px;background:rgb(200,0,0)}\
             #k2{--a:50px;width:var(--a, 33px);height:10px;background:rgb(0,0,200)}",
            "<div class=\"c\"><div id=\"k\"></div><div id=\"k2\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, FIX_RED).2, 33.0);
        assert_eq!(fixture_fill(&html, CssColor::rgb(0, 0, 200)).2, 50.0);
    }

    #[test]
    fn var_fixture_reference_into_cycle_is_not_itself_cyclic() {
        // --a <-> --b is a cycle. --c references --a but nothing
        // references --c back, so --c is not in the cycle: its own
        // fallback applies and --c = 12px. width: calc(var(--c) * 10)
        // = calc(12px * 10) = 120px.
        let style = fixture_style(
            &fixture_page(
                "#k{--a:var(--b);--b:var(--a);--c:var(--a, 12px);\
                 width:calc(var(--c) * 10)}",
                "<div class=\"c\"><div id=\"k\"></div></div>",
            ),
            "k",
        );
        let c = style
            .custom_properties
            .iter()
            .find(|(n, _)| n == "--c")
            .map(|(_, v)| v.clone());
        assert_eq!(c, Some(Some("12px".to_string())));
        assert_eq!(style.width, Some(120.0));
    }

    #[test]
    fn var_fixture_initial_is_guaranteed_invalid() {
        // :root sets --w:300px; #k resets it with `initial`, the
        // guaranteed-invalid value, so var(--w, 64px) -> 64px.
        let html = fixture_page(
            ":root{--w:300px}\
             #k{--w:initial;width:var(--w, 64px);height:10px;background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, FIX_RED).2, 64.0);
    }

    #[test]
    fn var_fixture_invalid_for_property_keeps_earlier_value_known_gap() {
        // Known gap (module docs): --len substitutes fine, but `20px`
        // is not a color. Per CSS Variables 1 the declaration is
        // invalid at computed-value time, so color should unset to the
        // inherited rgb(0,0,200). The engine instead keeps the earlier
        // cascaded rgb(200,0,0) from .k. This asserts the current
        // behaviour so a fix flips it deliberately.
        let style = fixture_style(
            &fixture_page(
                ".c{color:rgb(0,0,200)}.k{color:rgb(200,0,0)}\
                 #k{--len:20px;color:var(--len)}",
                "<div class=\"c\"><div class=\"k\" id=\"k\">x</div></div>",
            ),
            "k",
        );
        assert_eq!(
            style.color,
            CssColor::rgb(200, 0, 0),
            "gap: spec says rgb(0, 0, 200)"
        );
    }

    #[test]
    fn calc_fixture_percent_minus_px() {
        // calc(50% - 10px) of a 400px container = 200 - 10 = 190px.
        assert_eq!(fixture_width("width:calc(50% - 10px)"), 190.0);
        // calc((100% - 30px) / 2) = (400 - 30) / 2 = 185px.
        assert_eq!(fixture_width("width:calc((100% - 30px) / 2)"), 185.0);
    }

    #[test]
    fn calc_fixture_percent_plus_em() {
        // font-size 10px, so 2em = 20px: calc(25% + 2em) =
        // 100 + 20 = 120px. 1in = 96px: calc(1in + 10%) = 96 + 40
        // = 136px.
        assert_eq!(fixture_width("font-size:10px;width:calc(25% + 2em)"), 120.0);
        assert_eq!(fixture_width("width:calc(1in + 10%)"), 136.0);
    }

    #[test]
    fn calc_fixture_em_uses_own_font_size_in_any_order() {
        // em in width refers to the element's own computed font-size
        // (CSS Values 4 section 6.1.1), wherever font-size appears in
        // the rule: 20px * 10 + 5px = 205px. Before #762 the second
        // order gave 16 * 10 + 5 = 165px (em read the inherited 16px).
        assert_eq!(
            fixture_width("font-size:20px;width:calc(10em + 5px)"),
            205.0
        );
        assert_eq!(
            fixture_width("width:calc(10em + 5px);font-size:20px"),
            205.0
        );
        // A percentage font-size still resolves against the parent's
        // 16px: 150% = 24px, so 10em = 240px.
        assert_eq!(fixture_width("width:10em;font-size:150%"), 240.0);
        // Padding in em follows the same rule: font-size 10px, padding
        // 1em = 10px each side, width 100px -> 120px border box.
        assert_eq!(
            fixture_width("padding:1em;width:100px;font-size:10px"),
            120.0
        );
    }

    #[test]
    fn calc_fixture_min_max_mixed_absolute_units() {
        // font-size 10px: min(30em, 250px) = min(300, 250) = 250px.
        assert_eq!(
            fixture_width("font-size:10px;width:min(30em, 250px)"),
            250.0
        );
        // max(100px, 2rem, 1in) = max(100, 32, 96) = 100px.
        assert_eq!(fixture_width("width:max(100px, 2rem, 1in)"), 100.0);
        // max(2in, 150px) = max(192, 150) = 192px.
        assert_eq!(fixture_width("width:max(2in, 150px)"), 192.0);
    }

    #[test]
    fn calc_fixture_clamp_mixed_units() {
        // clamp(MIN, VAL, MAX) = max(MIN, min(VAL, MAX)).
        // 10rem = 160px: max(100, min(160, 150)) = 150px.
        assert_eq!(fixture_width("width:clamp(100px, 10rem, 150px)"), 150.0);
        // font-size 10px, 5em = 50px: max(100, min(50, 150)) = 100px.
        assert_eq!(
            fixture_width("font-size:10px;width:clamp(100px, 5em, 150px)"),
            100.0
        );
        // 1.25in = 120px sits inside [100, 150]: 120px.
        assert_eq!(fixture_width("width:clamp(100px, 1.25in, 150px)"), 120.0);
    }

    #[test]
    fn calc_fixture_var_inside_calc_with_percent() {
        // --side:120px, so calc(100% - var(--side) / 2) =
        // 400 - 120 / 2 = 340px.
        let html = fixture_page(
            ":root{--side:120px}\
             #k{width:calc(100% - var(--side) / 2);height:10px;background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, FIX_RED).2, 340.0);
    }

    #[test]
    fn calc_fixture_height_and_padding_from_em() {
        // font-size 10px: height calc(2 * 1.5em) = 30px, padding
        // calc(4px + 0.5em) = 9px on every side. Width 100px. The
        // background fills the border box: 100 + 2 * 9 = 118 wide,
        // 30 + 2 * 9 = 48 tall.
        let html = fixture_page(
            "#k{font-size:10px;width:100px;height:calc(2 * 1.5em);\
             padding:calc(4px + 0.5em);background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        let (_, _, w, h, _) = fixture_fill(&html, FIX_RED);
        assert_eq!((w, h), (118.0, 48.0));
    }

    #[test]
    fn calc_fixture_min_with_percent_is_dropped_known_gap() {
        // Known gap (module docs): min()/clamp() whose ordering needs
        // the percentage basis are dropped rather than deferred to
        // layout. Per spec min(50%, 300px) in a 400px container is
        // min(200, 300) = 200px; the engine drops the declaration, so
        // width stays auto and fills the 400px container.
        assert_eq!(
            fixture_width("width:min(50%, 300px)"),
            400.0,
            "gap: spec says 200px"
        );
    }

    #[test]
    fn calc_fixture_rem_and_vw_approximations_known_gap() {
        // Known gap (calc evaluator docs): declaration-level rem uses
        // a fixed 16px root and vw a fixed 1200px viewport.
        // html{font-size:20px}: per spec calc(2rem + 10px) = 40 + 10 =
        // 50px; the engine computes 2 * 16 + 10 = 42px.
        let html = fixture_page(
            "html{font-size:20px}\
             #k{width:calc(2rem + 10px);height:10px;background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, FIX_RED).2, 42.0, "gap: spec says 50px");
        // 900px viewport: per spec calc(10vw + 5px) = 90 + 5 = 95px;
        // the engine computes 10 * 12 + 5 = 125px.
        assert_eq!(
            fixture_width("width:calc(10vw + 5px)"),
            125.0,
            "gap: spec says 95px"
        );
    }

    #[test]
    fn radius_fixture_percent_is_elliptical() {
        // 200x100 box, border-radius:50%: horizontal radii resolve
        // against the width (100px), vertical against the height
        // (50px). Sums are 200 and 100, exactly the sides, so no
        // overlap scaling: every corner is (100, 50).
        let html = fixture_page(
            "#k{width:200px;height:100px;border-radius:50%;background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        let radii = fixture_fill(&html, FIX_RED).4;
        assert_eq!(radii.corners, [(100.0, 50.0); 4]);
    }

    #[test]
    fn radius_fixture_overlap_scales_every_corner() {
        // 100x100 box, border-radius:80px: each side wants
        // 80 + 80 = 160 > 100, so all radii scale by
        // f = min(100 / 160) = 0.625 -> 50px.
        let html = fixture_page(
            "#k{width:100px;height:100px;border-radius:80px;background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, FIX_RED).4.corners, [(50.0, 50.0); 4]);
        // 200x100 box, border-radius: 100px 20px (TL/BR 100, TR/BL 20).
        // Top: 100 + 20 = 120 <= 200. Right: TR.y + BR.y = 20 + 100 =
        // 120 > 100 -> 100/120. Bottom and left likewise 120. So
        // f = 100 / 120 = 5/6: TL/BR 100 * 5/6 = 83.33, TR/BL
        // 20 * 5/6 = 16.67.
        let html = fixture_page(
            "#k{width:200px;height:100px;border-radius:100px 20px;\
             background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        let corners = fixture_fill(&html, FIX_RED).4.corners;
        let f = 100.0f32 / 120.0;
        for (i, want) in [100.0 * f, 20.0 * f, 100.0 * f, 20.0 * f]
            .iter()
            .enumerate()
        {
            assert!(
                (corners[i].0 - want).abs() < 1e-3,
                "corner {i}: {corners:?}"
            );
            assert!(
                (corners[i].1 - want).abs() < 1e-3,
                "corner {i}: {corners:?}"
            );
        }
    }

    #[test]
    fn radius_fixture_calc_and_var_components() {
        // --r:6px: border-radius: calc(var(--r) * 2) / calc(var(--r) +
        // 4px) = 12px / 10px on every corner of a 100x60 box (no
        // overlap: 24 <= 100, 20 <= 60).
        let html = fixture_page(
            "#k{--r:6px;width:100px;height:60px;\
             border-radius:calc(var(--r) * 2) / calc(var(--r) + 4px);\
             background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        assert_eq!(fixture_fill(&html, FIX_RED).4.corners, [(12.0, 10.0); 4]);
    }

    #[test]
    fn radius_fixture_mixed_percent_sum_rejected_known_gap() {
        // Known gap (parse_radius_value docs): a radius is a
        // <length-percentage>, so calc(50% - 4px) is valid and on a
        // 100x60 box would be 50 - 4 = 46px horizontal, 30 - 4 = 26px
        // vertical. The engine cannot store a mixed radius and
        // rejects the declaration, so the earlier 10px stays.
        let html = fixture_page(
            "#k{width:100px;height:60px;border-radius:10px;\
             border-radius:calc(50% - 4px);background:rgb(200,0,0)}",
            "<div class=\"c\"><div id=\"k\"></div></div>",
        );
        assert_eq!(
            fixture_fill(&html, FIX_RED).4.corners,
            [(10.0, 10.0); 4],
            "gap: spec says (46, 26)"
        );
    }

    #[test]
    fn radius_fixture_overflow_clip_uses_inner_padding_edge() {
        // .box: 200x100 content, 5px border, radius 20px,
        // overflow:hidden, at (0,0). The clip is the padding box:
        // x = y = 5, 200x100, with inner radii 20 - 5 = 15px.
        // (6, 6) is outside the 15px top-left curve centred at
        // (20, 20): ((6-20)/15)^2 * 2 = 1.74 > 1 -> cut.
        // (12, 12): ((12-20)/15)^2 * 2 = 0.57 -> kept.
        // (204, 104) sits in the bottom-right corner square
        // (curve centre (190, 90)): ((204-190)/15)^2 * 2 = 1.74 -> cut.
        let html = "<html><head><style>body{margin:0}\
            .box{width:200px;height:100px;border:5px solid black;\
            border-radius:20px;overflow:hidden;background:yellow}\
            .kid{width:400px;height:300px;background:red}\
            </style></head><body><div class=\"box\"><div class=\"kid\"></div></div>\
            </body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("kid clip");
        let shape = clip.rounded_shapes().next().expect("rounded shape");
        assert_eq!(
            (shape.x, shape.y, shape.w, shape.h),
            (5.0, 5.0, 200.0, 100.0)
        );
        assert_eq!(shape.radii.corners, [(15.0, 15.0); 4]);
        assert!(!clip.contains(6.0, 6.0), "top-left curve cuts");
        assert!(clip.contains(12.0, 12.0), "inside top-left curve");
        assert!(!clip.contains(204.0, 104.0), "bottom-right curve cuts");
        assert!(clip.contains(105.0, 55.0), "centre kept");
        assert!(!clip.contains(210.0, 55.0), "outside the padding box");
    }

    #[test]
    fn radius_fixture_percent_circle_clip() {
        // 100x100 overflow:hidden box with border-radius:50% clips to
        // a circle of radius 50 centred at (50, 50).
        // (10, 10): (40/50)^2 * 2 = 1.28 > 1 -> cut.
        // (20, 20): (30/50)^2 * 2 = 0.72 -> kept.
        // (50, 1) is on the vertical axis, inside -> kept.
        let html = "<html><head><style>body{margin:0}\
            .box{width:100px;height:100px;border-radius:50%;overflow:hidden}\
            .kid{width:300px;height:300px;background:red}\
            </style></head><body><div class=\"box\"><div class=\"kid\"></div></div>\
            </body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("kid clip");
        assert_eq!(
            clip.rounded_shapes().next().expect("shape").radii.corners,
            [(50.0, 50.0); 4]
        );
        assert!(!clip.contains(10.0, 10.0));
        assert!(clip.contains(20.0, 20.0));
        assert!(clip.contains(50.0, 1.0));
    }

    #[test]
    fn contain_paint_clips_to_padding_box_without_scroller() {
        // Paint containment: oversized kid clipped to the
        // padding box (border excluded), no scroll box, and
        // the clipped overflow does not extend the page.
        let html = "<html><head><style>body{margin:0}\
            .box{contain:paint;width:200px;height:100px;padding:10px;\
            border:5px solid black;background:yellow}\
            .kid{width:400px;height:300px;background:red}\
            </style></head><body><div class=\"box\"><div class=\"kid\"></div></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert!(layout.scroll_boxes.is_empty(), "paint invents no scroller");
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(5.0, 5.0, 220.0, 120.0)),
            "clipped to padding box"
        );
        assert!(layout.height <= 130.0, "height {}", layout.height);
        assert!(layout.width <= 900.0);
        // Paint + overflow:auto keeps the scroll mechanism:
        // a real scroll box with a working offset, still
        // clipped to the same padding box.
        let html = "<html><head><style>body{margin:0}\
            .box{contain:paint;overflow:auto;width:200px;height:100px;background:yellow}\
            .kid{width:400px;height:300px;background:red}\
            </style></head><body><div class=\"box\"><div class=\"kid\"></div></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(layout.scroll_boxes.len(), 1, "overflow auto still scrolls");
        let b = &layout.scroll_boxes[0];
        assert_eq!((b.max_x(), b.max_y()), (200.0, 200.0));
        let mut state = ScrollState::new();
        state.set(&b.key, 50.0, 60.0);
        let layout = laid_out_vp(html, 900.0, 800.0, &state);
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).0, -50.0);
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(0.0, 0.0, 200.0, 100.0))
        );
        // Plain inline box: paint containment has no effect
        // (non-atomic inline-level), words flow unclipped.
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .plain{contain:paint;color:purple;font-weight:bold}\
            </style></head><body><p>Before <span class=\"plain\">inside words here</span> after</p></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(
            text_clip(&layout, "inside"),
            None,
            "inline paint contain is a no-op"
        );
    }

    #[test]
    fn contain_layout_floats_abspos_fixed_and_stacking() {
        // Layout containment: independent formatting context
        // (float contained, following text below it), abspos
        // and fixed descendants anchor to the box, and the box
        // is a stacking context (layers above a later static
        // sibling it overlaps).
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .box{contain:layout;width:300px;background:yellow;margin:20px 0 0 40px}\
            .f{float:left;width:80px;height:90px;background:blue}\
            .badge{position:absolute;right:0;bottom:0;width:50px;height:20px;background:red}\
            .chip{position:fixed;right:0;top:0;width:60px;height:20px;background:purple}\
            .after{height:30px;background:green;margin-top:-10px}\
            </style></head><body><div class=\"box\"><div class=\"f\"></div><p>Inside</p>\
            <div class=\"badge\"></div><div class=\"chip\"></div></div>\
            <div class=\"after\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        let (bx, by, bw, bh, bz) = fill_paint(&layout, CssColor::rgb(255, 255, 0));
        assert_eq!((bx, by, bw), (40.0, 20.0, 300.0));
        assert!(bh >= 90.0, "box contains its float: h={bh}");
        // Abspos badge: bottom-right of the containment box.
        let (rx, ry, rw, rh, _) = fill_paint(&layout, CssColor::rgb(255, 0, 0));
        assert_eq!(
            (rx + rw, ry + rh),
            (bx + bw, by + bh),
            "badge anchored to box"
        );
        // Fixed chip: top-right of the box, NOT the viewport.
        let (px, py, pw, _, _) = fill_paint(&layout, CssColor::rgb(128, 0, 128));
        assert_eq!(
            (px + pw, py),
            (bx + bw, by),
            "fixed captured by containment"
        );
        // Following block starts below the contained float
        // (minus its own negative margin), not beside it.
        let (_, gy, _, _, gz) = fill_paint(&layout, CssColor::rgb(0, 128, 0));
        assert!(gy >= by + 80.0, "after below float: {gy} vs box {by}+{bh}");
        // Stacking context: contained box layers above the
        // later static sibling.
        assert!(bz > gz, "contained z {bz} above sibling z {gz}");
        // Without containment the fixed chip goes to the
        // viewport corner and the float escapes the box.
        let plain = html.replace("contain:layout;", "");
        let layout = laid_out_vp(&plain, 900.0, 800.0, &ScrollState::default());
        let (px, py, pw, _, _) = fill_paint(&layout, CssColor::rgb(128, 0, 128));
        assert_eq!(
            (px + pw, py),
            (900.0, 0.0),
            "fixed at viewport without contain"
        );
        let (_, _, _, bh, _) = fill_paint(&layout, CssColor::rgb(255, 255, 0));
        assert!(bh < 90.0, "float escapes uncontained box: h={bh}");
    }

    #[test]
    fn contain_size_and_inline_size_sizing() {
        // Size containment: auto height as if empty, children
        // still paint (overflow visible) but do not size the
        // box; following content starts right below the
        // collapsed box.
        let html = "<html><head><style>body{margin:0}\
            .box{contain:size;background:yellow;padding:10px}\
            .kid{height:200px;background:red}\
            .after{height:30px;background:green}\
            </style></head><body><div class=\"box\"><div class=\"kid\"></div></div>\
            <div class=\"after\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        let (_, _, _, bh, _) = fill_paint(&layout, CssColor::rgb(255, 255, 0));
        assert_eq!(bh, 20.0, "padding only: sized as if empty");
        let (_, gy, _, _, _) = fill_paint(&layout, CssColor::rgb(0, 128, 0));
        assert_eq!(gy, 20.0, "after follows collapsed box");
        // contain-intrinsic-size placeholder stands in.
        let html = html.replace(
            "contain:size;",
            "contain:size;contain-intrinsic-size:150px 70px;",
        );
        let layout = laid_out_vp(&html, 900.0, 800.0, &ScrollState::default());
        let (_, _, _, bh, _) = fill_paint(&layout, CssColor::rgb(255, 255, 0));
        assert_eq!(bh, 90.0, "70 placeholder + 20 padding");
        // Explicit height wins over size containment.
        let html = html.replace("padding:10px", "padding:10px;height:120px");
        let layout = laid_out_vp(&html, 900.0, 800.0, &ScrollState::default());
        let (_, _, _, bh, _) = fill_paint(&layout, CssColor::rgb(255, 255, 0));
        assert_eq!(bh, 140.0, "explicit height + padding");
        // Inline-size: shrink-to-fit width as if empty (float),
        // block axis still content-sized.
        let html = "<html><head><style>body{margin:0}\
            .f{float:left;contain:inline-size;background:yellow;padding:10px}\
            .kid{width:300px;height:80px;background:red}\
            </style></head><body><div class=\"f\"><div class=\"kid\"></div></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        let (_, _, bw, bh, _) = fill_paint(&layout, CssColor::rgb(255, 255, 0));
        assert!(bw <= 60.0, "inline size as if empty: w={bw}");
        assert_eq!(bh, 100.0, "height still from content");
        // Strict combines both: collapsed and clipped.
        let html = "<html><head><style>body{margin:0}\
            .box{contain:strict;background:yellow}\
            .kid{width:400px;height:200px;background:red}\
            .after{height:30px;background:green}\
            </style></head><body><div class=\"box\"><div class=\"kid\"></div></div>\
            <div class=\"after\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        let (_, gy, _, _, _) = fill_paint(&layout, CssColor::rgb(0, 128, 0));
        assert_eq!(gy, 0.0, "strict box collapses to zero height");
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("strict clips");
        assert_eq!(clip.h, 0.0, "kid clipped to collapsed box");
        assert!(layout.height <= 30.0, "height {}", layout.height);
    }

    #[test]
    fn contain_on_html_or_body_disables_body_propagation() {
        // Pure function: disabled propagation means a visible
        // root no longer defers to the body.
        let got = propagate_root_overflow(
            Some((Overflow::Visible, Overflow::Visible)),
            Some((Overflow::Hidden, Overflow::Hidden)),
            true,
        );
        assert_eq!(
            (got.viewport_x, got.viewport_y),
            (Overflow::Auto, Overflow::Auto),
            "viewport takes root visible as auto"
        );
        assert_eq!(got.source, ViewportOverflowSource::Root);
        assert_eq!(got.body_used, (Overflow::Hidden, Overflow::Hidden));
        assert!(got.body_propagation_disabled);
        // Root's own propagation is unaffected by containment.
        let got = propagate_root_overflow(
            Some((Overflow::Hidden, Overflow::Visible)),
            Some((Overflow::Auto, Overflow::Auto)),
            true,
        );
        assert_eq!(
            (got.viewport_x, got.viewport_y),
            (Overflow::Hidden, Overflow::Auto)
        );
        assert_eq!(got.source, ViewportOverflowSource::Root);
        // End to end: body contain + overflow:hidden no longer
        // locks page scroll; the body box clips/scrolls as an
        // ordinary box (fixed height here) and the viewport
        // stays auto. Background does not propagate either.
        let html = "<html><head><style>\
            body{margin:0;contain:layout;overflow:hidden;height:300px;background:red}\
            .kid{width:200px;height:2000px;background:blue}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(
            (layout.viewport_overflow_x, layout.viewport_overflow_y),
            (Overflow::Auto, Overflow::Auto),
            "no viewport lock"
        );
        assert_eq!(
            layout.viewport_overflow_source,
            ViewportOverflowSource::Root
        );
        assert_eq!(layout.background, None, "body background not propagated");
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(0, 0, 255)),
            Some(ClipRect::new(0.0, 0.0, 900.0, 300.0)),
            "body box clips its own overflow"
        );
        assert!(layout.height <= 300.0, "height {}", layout.height);
        // Containment on html disables body propagation too.
        let html = "<html><head><style>html{contain:style}\
            body{margin:0;overflow:hidden;height:300px}\
            .kid{width:200px;height:2000px;background:blue}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(layout.viewport_overflow_y, Overflow::Auto);
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(0, 0, 255)),
            Some(ClipRect::new(0.0, 0.0, 900.0, 300.0))
        );
        // But html's own overflow still propagates even with
        // containment on body.
        let html = "<html><head><style>html{overflow:hidden}\
            body{margin:0;contain:paint}\
            .kid{width:200px;height:2000px;background:blue}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(layout.viewport_overflow_y, Overflow::Hidden);
        assert_eq!(layout.max_scroll_y(800.0), 0.0, "root lock stands");
        // Sanity: without containment the same body hidden
        // still propagates and locks (existing behavior).
        let html = "<html><head><style>body{margin:0;overflow:hidden;background:red}\
            .kid{width:200px;height:2000px;background:blue}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(
            layout.viewport_overflow_source,
            ViewportOverflowSource::Body
        );
        assert_eq!(layout.viewport_overflow_y, Overflow::Hidden);
        assert_eq!(layout.background, Some(CssColor::rgb(255, 0, 0)));
    }

    #[test]
    fn inline_block_overflow_hidden_clips_in_line() {
        // The chip sits in the line between two words; its
        // oversized kid clips to the chip padding box and
        // nothing paints past it; the next line clears it.
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .ib{display:inline-block;width:120px;height:40px;overflow:hidden;\
            background:yellow}\
            .kid{width:300px;height:200px;background:red}\
            </style></head><body><p>Before <span class=\"ib\"><div class=\"kid\"></div></span> After</p>\
            <p>NextLine</p></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        let (yx, yy, yw, yh, _) = fill_paint(&layout, CssColor::rgb(255, 255, 0));
        assert_eq!((yw, yh), (120.0, 40.0), "chip keeps its size");
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(yx, yy, 120.0, 40.0)),
            "kid clipped to the chip, no paint escape"
        );
        assert!(layout.scroll_boxes.is_empty());
        let (bx, by) = text_pos(&layout, "Before");
        let (ax, ay) = text_pos(&layout, "After");
        assert!(
            bx < yx && ax >= yx + 120.0,
            "words flank the chip {bx} {yx} {ax}"
        );
        assert!((by - ay).abs() < 0.6, "same line");
        let (_, ny) = text_pos(&layout, "NextLine");
        assert!(
            ny >= yy + 40.0,
            "next line below chip: {ny} vs {}",
            yy + 40.0
        );
        // Clipped kid does not extend the page.
        assert!(layout.height < 120.0, "height {}", layout.height);
    }

    #[test]
    fn inline_block_overflow_auto_scrolls() {
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .ib{display:inline-block;width:120px;height:40px;overflow:auto;\
            background:yellow}\
            .kid{width:300px;height:200px;background:red}\
            </style></head><body><p>Lead <span class=\"ib\"><div class=\"kid\"></div></span> Tail</p></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(layout.scroll_boxes.len(), 1);
        let b = layout.scroll_boxes[0].clone();
        assert_eq!((b.w, b.h), (120.0, 40.0));
        assert_eq!((b.content_w, b.content_h), (300.0, 200.0));
        assert_eq!((b.max_x(), b.max_y()), (180.0, 160.0));
        assert!(b.shows_vbar() && b.shows_hbar());
        let (kx, ky, _, _, _) = fill_paint(&layout, CssColor::rgb(255, 0, 0));
        assert_eq!((kx, ky), (b.x, b.y), "kid starts at chip origin");
        // Offset translates the kid under the unmoved clip.
        let mut state = ScrollState::new();
        state.set(&b.key, 60.0, 50.0);
        let layout = laid_out_vp(html, 900.0, 800.0, &state);
        let b2 = &layout.scroll_boxes[0];
        assert_eq!((b2.scroll_x, b2.scroll_y), (60.0, 50.0));
        assert_eq!((b2.x, b2.y), (b.x, b.y), "chip itself does not move");
        let (kx, ky, _, _, _) = fill_paint(&layout, CssColor::rgb(255, 0, 0));
        assert_eq!((kx, ky), (b.x - 60.0, b.y - 50.0));
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(b.x, b.y, 120.0, 40.0))
        );
        // Wheel routing finds the chip.
        assert!(layout.scroll_box_at(b.x + 10.0, b.y + 10.0).is_some());
    }

    #[test]
    fn inline_block_scroll_clip_and_shrink_to_fit() {
        // scroll: bars even when content fits. clip: clips,
        // no box. Shrink-to-fit visible chip hugs its text.
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .sc{display:inline-block;width:120px;height:40px;overflow:scroll;background:yellow}\
            .cl{display:inline-block;width:120px;height:40px;overflow:clip;background:blue}\
            .fit{display:inline-block;padding:4px 10px;background:green}\
            .kid{width:300px;height:200px;background:red}\
            .small{width:50px;height:20px;background:red}\
            </style></head><body><p><span class=\"sc\"><div class=\"small\"></div></span>\
            <span class=\"cl\"><div class=\"kid\"></div></span>\
            <span class=\"fit\">Chip</span> End</p></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(layout.scroll_boxes.len(), 1, "only the scroll chip");
        let b = &layout.scroll_boxes[0];
        assert!(b.shows_vbar() && b.shows_hbar(), "scroll always bars");
        assert_eq!(b.max_y(), 0.0);
        // Clip chip's kid (second red fill) is clipped to it.
        let (bx, by, bw, bh, _) = fill_paint(&layout, CssColor::rgb(0, 0, 255));
        let red_clips: Vec<Option<ClipRect>> = layout
            .items
            .iter()
            .filter_map(|p| match p {
                Paint::Fill { color, clip, .. } if *color == CssColor::rgb(255, 0, 0) => {
                    Some(*clip)
                }
                _ => None,
            })
            .collect();
        assert!(
            red_clips.contains(&Some(ClipRect::new(bx, by, bw, bh))),
            "clip chip clips its kid: {red_clips:?}"
        );
        // Shrink-to-fit: green chip is text + padding, and
        // the following word sits beside it on the line.
        let (gx, _, gw, _, _) = fill_paint(&layout, CssColor::rgb(0, 128, 0));
        assert!(gw > 40.0 && gw < 110.0, "shrink width {gw}");
        let (ex, _) = text_pos(&layout, "End");
        assert!(ex >= gx + gw, "End beside chip {ex} vs {}", gx + gw);
    }

    #[test]
    fn plain_inline_overflow_is_inapplicable() {
        // CSS Overflow does not apply to a non-replaced
        // inline box: width/height/overflow are ignored, the
        // words flow and wrap inside the container, no clip
        // or scroll box is invented, and nothing paints past
        // the container edge.
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .box{width:300px}\
            .in{overflow:hidden;width:40px;height:10px}\
            </style></head><body><div class=\"box\"><p><span class=\"in\">\
            alpha bravo charlie delta echo foxtrot golf hotel india juliet</span></p></div>\
            <p>AfterBox</p></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert!(layout.scroll_boxes.is_empty());
        for word in ["alpha", "charlie", "foxtrot", "juliet"] {
            let (x, _) = text_pos(&layout, word);
            assert!(x < 300.0, "{word} inside container x={x}");
            assert_eq!(text_clip(&layout, word), None, "no invented clip");
        }
        // Wrapped over several lines, not clipped to 10px.
        let (_, ay) = text_pos(&layout, "alpha");
        let (_, jy) = text_pos(&layout, "juliet");
        assert!(jy > ay + 20.0, "wrapped: {ay} -> {jy}");
        let (_, after_y) = text_pos(&layout, "AfterBox");
        assert!(after_y > jy, "following content below the wrap");
    }

    #[test]
    fn inline_block_inside_scroller_moves_with_it() {
        // An auto chip inside an auto page scroller: the
        // outer offset moves the chip and its bar geometry;
        // the chip's own offset still applies inside.
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .outer{width:400px;height:100px;overflow:auto}\
            .spacer{height:60px}\
            .ib{display:inline-block;width:120px;height:40px;overflow:auto}\
            .kid{width:300px;height:200px;background:red}\
            .tail{height:200px}\
            </style></head><body><div class=\"outer\"><div class=\"spacer\"></div>\
            <p><span class=\"ib\"><div class=\"kid\"></div></span></p>\
            <div class=\"tail\"></div></div></body></html>";
        let layout = laid_out_vp(html, 900.0, 800.0, &ScrollState::default());
        assert_eq!(layout.scroll_boxes.len(), 2);
        let chip = layout
            .scroll_boxes
            .iter()
            .find(|b| b.w == 120.0)
            .expect("chip box")
            .clone();
        let outer = layout
            .scroll_boxes
            .iter()
            .find(|b| b.w == 400.0)
            .expect("outer box")
            .clone();
        assert_eq!(chip.y, 60.0);
        assert_eq!(
            chip.clip,
            Some(ClipRect::new(0.0, 0.0, 400.0, 100.0)),
            "chip clipped by outer scroller"
        );
        let mut state = ScrollState::new();
        state.set(&outer.key, 0.0, 50.0);
        state.set(&chip.key, 0.0, 30.0);
        let layout = laid_out_vp(html, 900.0, 800.0, &state);
        let chip2 = layout
            .scroll_boxes
            .iter()
            .find(|b| b.w == 120.0)
            .expect("chip box");
        assert_eq!(chip2.y, 10.0, "chip moved up by outer offset");
        assert_eq!(chip2.scroll_y, 30.0);
        // Kid: natural 60 - outer 50 - chip 30 = -20, clipped
        // to the moved chip (10..50) inside the outer clip.
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).1, -20.0);
        assert_eq!(
            fill_clip(&layout, CssColor::rgb(255, 0, 0)),
            Some(ClipRect::new(0.0, 10.0, 120.0, 40.0))
        );
    }

    #[test]
    fn floats_stack_side_by_side_then_drop() {
        let html = "<html><head><style>body{margin:0} .wrap{width:600px}\
            .a{float:left;width:200px;height:50px;background:red}\
            .b{float:left;width:200px;height:50px;background:green}\
            .c{float:left;width:250px;height:50px;background:blue}\
            </style></head><body><div class=\"wrap\">\
            <div class=\"a\"></div><div class=\"b\"></div><div class=\"c\"></div>\
            </div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).0, 0.0);
        assert_eq!(fill_paint(&layout, CssColor::rgb(0, 128, 0)).0, 200.0);
        let (cx, cy, _, _, _) = fill_paint(&layout, CssColor::rgb(0, 0, 255));
        assert_eq!((cx, cy), (0.0, 50.0), "third float drops to next row");
    }

    #[test]
    fn relative_shift_does_not_move_siblings() {
        let html = "<html><head><style>body{margin:0} p{margin:0}\
            .rel{position:relative;left:30px;top:10px}</style></head><body>\
            <p class=\"rel\">Shifted</p><p>Sibling</p></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (sx, sy, _, _) = text_paint(&layout, "Shifted");
        let (bx, by, _, _) = text_paint(&layout, "Sibling");
        assert_eq!(sx, 30.0);
        assert_eq!(bx, 0.0);
        // Sibling baseline is one line below the unshifted
        // position (16px font, 1.35 line height).
        assert!((by - 16.0 - 21.6).abs() < 0.6, "sibling baseline {by}");
        assert!((sy - 26.0).abs() < 0.6, "shifted baseline {sy}");
    }

    #[test]
    fn absolute_against_relative_ancestor_and_stretch() {
        let html = "<html><head><style>body{margin:0}\
            .card{position:relative;width:400px;height:200px;background:yellow}\
            .badge{position:absolute;right:10px;bottom:10px;width:80px;height:30px;background:red}\
            .bar{position:absolute;left:10px;right:10px;top:5px;height:20px;background:blue}\
            </style></head><body><div class=\"card\">\
            <span class=\"badge\"></span><div class=\"bar\"></div><p>CardText</p></div>\
            <div>AfterCard</div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let (bx, by, bw, bh, _) = fill_paint(&layout, CssColor::rgb(255, 0, 0));
        assert_eq!((bx, by, bw, bh), (310.0, 160.0, 80.0, 30.0));
        let (bar_x, bar_y, bar_w, _, _) = fill_paint(&layout, CssColor::rgb(0, 0, 255));
        assert_eq!((bar_x, bar_y, bar_w), (10.0, 5.0, 380.0));
        // Abspos children do not add to card height.
        let (_, after_y, _, _) = text_paint(&layout, "AfterCard");
        assert!((after_y - 216.0).abs() < 0.6, "after baseline {after_y}");
    }

    #[test]
    fn fixed_against_viewport_and_z_index_paint_order() {
        let html = "<html><head><style>body{margin:0}\
            .dock{position:fixed;right:0;bottom:0;width:100px;height:40px;background:red}\
            .hi{position:absolute;left:0;top:0;width:50px;height:50px;background:blue;z-index:2}\
            .lo{position:absolute;left:0;top:0;width:50px;height:50px;background:green;z-index:1}\
            .under{position:absolute;left:0;top:60px;width:50px;height:20px;background:yellow;z-index:-1}\
            </style></head><body><div class=\"hi\"></div><div class=\"lo\"></div>\
            <div class=\"under\"></div><p>StaticText</p><div class=\"dock\"></div>\
            </body></html>";
        let doc = parse_html(html, "https://example.com/");
        let layout = layout_document_viewport(
            &doc,
            900.0,
            600.0,
            1.0,
            &approx_measure,
            &FormState::default(),
        );
        let (dx, dy, dw, dh, _) = fill_paint(&layout, CssColor::rgb(255, 0, 0));
        assert_eq!((dx, dy, dw, dh), (800.0, 560.0, 100.0, 40.0));
        // z-index wins over document order: blue (z2, first in
        // DOM) paints after green (z1).
        let index_of = |color: CssColor| {
            layout
                .items
                .iter()
                .position(|p| matches!(p, Paint::Fill { color: c, .. } if *c == color))
                .unwrap()
        };
        assert!(index_of(CssColor::rgb(0, 0, 255)) > index_of(CssColor::rgb(0, 128, 0)));
        // Negative z paints behind in-flow text.
        let text_index = layout
            .items
            .iter()
            .position(|p| matches!(p, Paint::Text { text, .. } if text == "StaticText"))
            .unwrap();
        assert!(index_of(CssColor::rgb(255, 255, 0)) < text_index);
    }

    #[test]
    fn sticky_top_offset_capped_by_container() {
        let html = "<html><head><style>body{margin:0}\
            .wrap{height:300px} .stick{position:sticky;top:20px;height:30px;background:red}\
            </style></head><body><div class=\"wrap\"><div class=\"stick\"></div>\
            <p>Content</p></div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).1, 20.0);
        // Short container caps the shift.
        let html = "<html><head><style>body{margin:0}\
            .wrap{height:40px} .stick{position:sticky;top:20px;height:30px;background:red}\
            </style></head><body><div class=\"wrap\"><div class=\"stick\"></div>\
            </div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(fill_paint(&layout, CssColor::rgb(255, 0, 0)).1, 10.0);
    }
    fn text_color(layout: &Layout, needle: &str) -> CssColor {
        layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Text { text, color, .. } if text.contains(needle) => Some(*color),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no text run containing {needle:?}"))
    }

    #[test]
    fn selector_combinators_attributes_and_pseudos() {
        let html = r#"<html><head><style>
            body{margin:0}
            div > p { color: rgb(1,0,0) }
            h2 + p { color: rgb(2,0,0) }
            h2 ~ span { color: rgb(3,0,0) }
            [data-kind="News" i] { color: rgb(4,0,0) }
            [lang|="en"] { color: rgb(5,0,0) }
            a[href^="https"] { color: rgb(6,0,0) }
            a[href$=".pdf"] { color: rgb(7,0,0) }
            [class~="hot"] { color: rgb(8,0,0) }
            li:first-child { color: rgb(9,0,0) }
            li:last-child { color: rgb(10,0,0) }
            li:nth-child(2n) { background: rgb(11,0,0) }
            li:nth-of-type(3) { color: rgb(12,0,0) }
            p:not(.skip) { font-weight: bold }
            :is(h2, h3) { color: rgb(13,0,0) }
            :where(#wrap) p { color: rgb(14,0,0) }
            input:checked { background: rgb(15,0,0) }
            :root { color: rgb(16,0,0) }
            html body p.deep { color: rgb(17,0,0) }
            </style></head><body>
            <div id="wrap"><p>ChildPara</p><section><p class="deep">DeepPara</p></section></div>
            <h2>HeadTwo</h2><p>AdjacentPara</p><span>GeneralSpan</span>
            <p data-kind="news">AttrPara</p>
            <p lang="en-US">LangPara</p>
            <p><a href="https://example.com/x">SecureLink</a>
               <a href="/doc.pdf">PdfLink</a></p>
            <p class="warm hot">HotPara</p>
            <ul><li>ItemOne</li><li>ItemTwo</li><li>ItemThree</li><li>ItemFour</li></ul>
            <input type="checkbox" checked>
            </body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        // Child combinator, but :where(#wrap) p has lower
        // specificity than div > p, so ChildPara stays rgb(1..).
        assert_eq!(text_color(&layout, "ChildPara"), CssColor::rgb(1, 0, 0));
        assert_eq!(text_color(&layout, "DeepPara"), CssColor::rgb(17, 0, 0));
        assert_eq!(text_color(&layout, "AdjacentPara"), CssColor::rgb(2, 0, 0));
        assert_eq!(text_color(&layout, "GeneralSpan"), CssColor::rgb(3, 0, 0));
        assert_eq!(text_color(&layout, "AttrPara"), CssColor::rgb(4, 0, 0));
        assert_eq!(text_color(&layout, "LangPara"), CssColor::rgb(5, 0, 0));
        assert_eq!(text_color(&layout, "SecureLink"), CssColor::rgb(6, 0, 0));
        assert_eq!(text_color(&layout, "PdfLink"), CssColor::rgb(7, 0, 0));
        assert_eq!(text_color(&layout, "HotPara"), CssColor::rgb(8, 0, 0));
        assert_eq!(text_color(&layout, "ItemOne"), CssColor::rgb(9, 0, 0));
        assert_eq!(text_color(&layout, "ItemThree"), CssColor::rgb(12, 0, 0));
        // nth-child(2n) background on even items; last-child color
        // wins over nth-of-type(4) absence for ItemFour.
        assert_eq!(text_color(&layout, "ItemFour"), CssColor::rgb(10, 0, 0));
        assert!(
            layout.items.iter().any(|p| matches!(
                p,
                Paint::Fill { color, .. } if *color == CssColor::rgb(11, 0, 0)
            )),
            "nth-child(2n) background missing"
        );
        assert_eq!(text_color(&layout, "HeadTwo"), CssColor::rgb(13, 0, 0));
    }

    #[test]
    fn has_relative_selector_matching_and_cascade() {
        let html = r#"<html><head><style>
            body{margin:0}
            .card:has(> img) { color: rgb(1,0,0) }
            .card:has(.badge) { background: rgb(2,0,0) }
            h2:has(+ p) { color: rgb(3,0,0) }
            h3:has(~ .later) { color: rgb(4,0,0) }
            section:has(> ul li.hot) { color: rgb(5,0,0) }
            div:has(.alpha, .beta) { border-color: rgb(6,0,0) }
            article:not(:has(img)) { color: rgb(7,0,0) }
            </style></head><body>
            <div class="card"><img alt="x"><p>ImgCard</p></div>
            <div class="card"><span><span class="badge">B</span></span><p>BadgeCard</p></div>
            <div class="card"><p>PlainCard</p></div>
            <h2>HeadAdj</h2><p>AfterHead</p>
            <h2>HeadNoAdj</h2><span>NotPara</span>
            <h3>HeadLater</h3><span>x</span><span class="later">LaterSpan</span>
            <span class="later">EarlyLater</span><h3>HeadTooLate</h3>
            <section><ul><li>cold</li><li class="hot">HotItem</li></ul></section>
            <section><div><ul><li class="hot">NestedHot</li></ul></div></section>
            <article><p>TextArticle</p></article>
            <article><img alt="y"><p>ImgArticle</p></article>
            </body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        // Child anchor: only the card whose direct child is img.
        assert_eq!(text_color(&layout, "ImgCard"), CssColor::rgb(1, 0, 0));
        assert_ne!(text_color(&layout, "BadgeCard"), CssColor::rgb(1, 0, 0));
        assert_ne!(text_color(&layout, "PlainCard"), CssColor::rgb(1, 0, 0));
        // Descendant anchor reaches the nested badge (background).
        assert!(layout.items.iter().any(|p| matches!(
            p,
            Paint::Fill { color, .. } if *color == CssColor::rgb(2, 0, 0)
        )));
        // Adjacent-sibling anchor, and its absence.
        assert_eq!(text_color(&layout, "HeadAdj"), CssColor::rgb(3, 0, 0));
        assert_ne!(text_color(&layout, "HeadNoAdj"), CssColor::rgb(3, 0, 0));
        // General-sibling anchor looks forward only.
        assert_eq!(text_color(&layout, "HeadLater"), CssColor::rgb(4, 0, 0));
        assert_ne!(text_color(&layout, "HeadTooLate"), CssColor::rgb(4, 0, 0));
        // Complex relative selector: child ul, descendant li.hot.
        // The second section's ul is a grandchild, so no match and
        // NestedHot keeps the default color.
        assert_eq!(text_color(&layout, "HotItem"), CssColor::rgb(5, 0, 0));
        assert_ne!(text_color(&layout, "NestedHot"), CssColor::rgb(5, 0, 0));
        // :not(:has(...)) composes.
        assert_eq!(text_color(&layout, "TextArticle"), CssColor::rgb(7, 0, 0));
        assert_ne!(text_color(&layout, "ImgArticle"), CssColor::rgb(7, 0, 0));
    }

    #[test]
    fn has_anchor_is_strict_and_specificity_is_max_argument() {
        // div:has(div span): the outer div must not match through
        // itself; only a div with a descendant div wrapping a span.
        let html = r#"<html><head><style>
            body{margin:0}
            div:has(div span) { color: rgb(1,0,0) }
            </style></head><body>
            <div><span>DirectSpan</span></div>
            <div><div><span>NestedSpan</span></div></div>
            </body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_ne!(text_color(&layout, "DirectSpan"), CssColor::rgb(1, 0, 0));
        assert_eq!(text_color(&layout, "NestedSpan"), CssColor::rgb(1, 0, 0));

        // Specificity: max argument, anchor adds nothing; :where
        // still zeroes everything inside it.
        assert_eq!(
            parse_selector("div:has(> #hero)").unwrap().specificity,
            (1, 0, 1)
        );
        assert_eq!(
            parse_selector(":has(.a, #b, span)").unwrap().specificity,
            (1, 0, 0)
        );
        assert_eq!(
            parse_selector(":where(:has(#hero))").unwrap().specificity,
            (0, 0, 0)
        );
        assert_eq!(
            parse_selector("a:has(+ img.thumb)").unwrap().specificity,
            (0, 1, 2)
        );
        // Case-insensitive name, whitespace around the combinator.
        assert!(parse_selector("div:HAS( > img )").is_some());
        assert!(parse_selector("div:has(> :not(span))").is_some());
        assert!(parse_selector("div:not(:has(img))").is_some());
    }

    #[test]
    fn has_invalid_arguments_drop_the_selector() {
        for bad in [
            "div:has",    // missing argument
            "div:has()",  // empty
            "div:has(>)", // combinator with no selector
            "div:has(> )",
            "div:has(>> img)", // doubled combinator
            "div:has(+ ~ img)",
            "div:has(img,)", // empty list item
            "div:has(, img)",
            "div:has(img,, span)",
            "div:has(:has(img))",        // nested :has is invalid
            "div:has(> :is(:has(img)))", // nested through :is too
            "div:has(::before)",         // pseudo-element inside
            "div:has(> img::after)",
            "div:has(:bogus-pseudo)", // unknown pseudo inside
            "div:has([href)",         // unbalanced attribute
            "div:has(img",            // unbalanced paren
        ] {
            assert!(parse_selector(bad).is_none(), "{bad} must be invalid");
        }
        // An invalid :has rule does not poison sibling rules, and a
        // deeply nested functional pseudo drops instead of
        // overflowing the stack.
        let deep = format!("div{}img{}", ":not(".repeat(200), ")".repeat(200));
        assert!(parse_selector(&deep).is_none());
        let html = r#"<html><head><style>
            body{margin:0}
            div:has(>> img) { color: rgb(1,0,0) }
            div:has(> img) { color: rgb(2,0,0) }
            </style></head><body>
            <div><img alt="x"><p>Survivor</p></div>
            </body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(text_color(&layout, "Survivor"), CssColor::rgb(2, 0, 0));
    }

    #[test]
    fn media_supports_layer_and_style_media_attr() {
        let html = r#"<html><head><style>
            body{margin:0} p{color:rgb(1,0,0)}
            @media (max-width: 700px) { p { color: rgb(2,0,0) } }
            @media screen and (min-width: 701px) { p { background: rgb(3,0,0) } }
            @media print { p { color: rgb(4,0,0) } }
            @media (prefers-color-scheme: dark) { span { color: rgb(5,0,0) } }
            @media (width >= 1000px) { em { color: rgb(6,0,0) } }
            @media not screen { strong { color: rgb(7,0,0) } }
            @supports (display: flex) { b { color: rgb(8,0,0) } }
            @supports (transform: rotate(1deg)) { i { color: rgb(9,0,0) } }
            @supports not (display: flex) { u { color: rgb(10,0,0) } }
            @layer base { small { color: rgb(11,0,0) } }
            @media (max-width: 700px) {
              @media (prefers-color-scheme: dark) { q { color: rgb(12,0,0) } }
            }
            </style>
            <style media="(max-width: 700px)">cite{color:rgb(13,0,0)}</style>
            </head><body><p>MediaPara</p><span>SchemeSpan</span><em>RangeEm</em>
            <strong>NotStrong</strong><b>SupportsB</b><i>SupportsI</i>
            <u>SupportsU</u><small>LayerSmall</small><q>NestedQ</q>
            <cite>AttrCite</cite></body></html>"#;
        // Wide + light (defaults are 1280x800 light).
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(text_color(&layout, "MediaPara"), CssColor::rgb(1, 0, 0));
        assert_eq!(text_color(&layout, "RangeEm"), CssColor::rgb(6, 0, 0));
        assert_eq!(text_color(&layout, "SupportsB"), CssColor::rgb(8, 0, 0));
        assert_ne!(text_color(&layout, "SupportsI"), CssColor::rgb(9, 0, 0));
        assert_ne!(text_color(&layout, "SupportsU"), CssColor::rgb(10, 0, 0));
        assert_eq!(text_color(&layout, "LayerSmall"), CssColor::rgb(11, 0, 0));
        assert_ne!(text_color(&layout, "SchemeSpan"), CssColor::rgb(5, 0, 0));
        assert_ne!(text_color(&layout, "NotStrong"), CssColor::rgb(7, 0, 0));
        assert_ne!(text_color(&layout, "AttrCite"), CssColor::rgb(13, 0, 0));

        // Narrow + dark: media rules flip.
        let mut doc = parse_html(html, "https://example.com/");
        doc.set_media_env(600.0, 800.0, true);
        let layout = layout_document(&doc, 600.0, 1.0, &approx_measure);
        assert_eq!(text_color(&layout, "MediaPara"), CssColor::rgb(2, 0, 0));
        assert_eq!(text_color(&layout, "SchemeSpan"), CssColor::rgb(5, 0, 0));
        assert_eq!(text_color(&layout, "NestedQ"), CssColor::rgb(12, 0, 0));
        assert_eq!(text_color(&layout, "AttrCite"), CssColor::rgb(13, 0, 0));
        assert_ne!(text_color(&layout, "RangeEm"), CssColor::rgb(6, 0, 0));
    }

    #[test]
    fn hostile_css_and_html_are_capped_not_crashes() {
        let env = MediaEnv {
            width: 1000.0,
            height: 500.0,
            dark: false,
            reduced_motion: false,
            resolution_dppx: 1.0,
        };
        // Media condition nesting recursed per `not`/group.
        let nots = format!("{} (width: 1000px)", "not ".repeat(5000));
        assert!(!parse_media_query_list(&nots).matches(&env));
        let groups = format!("{}(width: 1000px){}", "(".repeat(5000), ")".repeat(5000));
        assert!(!parse_media_query_list(&groups).matches(&env));
        assert!(parse_media_query_list("((width: 1000px))").matches(&env));
        // @supports condition nesting/chains recursed per
        // `not`, group, and operator.
        assert!(!supports_condition(&format!(
            "{} (display: flex)",
            "not ".repeat(5001)
        )));
        assert!(supports_condition(&format!(
            "{} (display: flex)",
            "not ".repeat(5000)
        )));
        assert!(!supports_condition(&format!(
            "{}(display: flex){}",
            "(".repeat(5000),
            ")".repeat(5000)
        )));
        assert!(supports_condition("((display: flex))"));
        assert!(supports_condition(
            &vec!["(display: flex)"; 5000].join(" and ")
        ));
        assert!(supports_condition(
            &vec!["(bogus-prop: x)"; 5000]
                .join(" or ")
                .replace("(bogus-prop: x)", "(display: flex)")
        ));
        assert!(!supports_condition("(display: flex) and (bogus-prop: x)"));
        // Media calc factor nesting recursed per paren/sign/call.
        let deep_calc = format!(
            "(width: {}1000px{})",
            "calc(".repeat(5000),
            ")".repeat(5000)
        );
        assert!(!parse_media_query_list(&deep_calc).matches(&env));
        let deep_signs = format!("(width: {}1000px)", "-".repeat(5000));
        assert!(!parse_media_query_list(&deep_signs).matches(&env));
        assert!(parse_media_query_list("(width: calc(calc(1000px)))").matches(&env));
        // Combinator chains recurse in matching.
        assert!(parse_selector(&vec!["div"; 5000].join(" ")).is_none());
        assert!(parse_selector(&vec!["div"; 40].join(" > ")).is_some());
        // Rule/declaration/import/font-face floods.
        let sheet = parse_css(&"p{color:red}".repeat(100_000));
        assert_eq!(sheet.rules.len(), MAX_CSS_RULES);
        let sheet = parse_css(&format!("{} {{color:red}}", vec!["p"; 100_000].join(",")));
        assert_eq!(sheet.rules.len(), MAX_CSS_RULES);
        assert_eq!(
            parse_declarations_full(&"color:red;".repeat(100_000)).len(),
            MAX_DECLARATIONS
        );
        let sheet = parse_css(&"@import \"x.css\";".repeat(10_000));
        assert_eq!(sheet.imports.len(), MAX_CSS_IMPORTS);
        // Element flood: tags past the cap drop, text remains,
        // raw-text content past the cap is not reparsed.
        let html = format!(
            "<body>{}<script>var leaked = 1;</script>tail</body>",
            "<p>x</p>".repeat(MAX_HTML_ELEMENTS + 10_000)
        );
        let doc = parse_html(&html, "https://example.com/");
        assert!(doc.root.count_tag("p") <= MAX_HTML_ELEMENTS);
        assert_eq!(doc.root.count_tag("script"), 0);
        assert!(doc.plain_text().contains("tail"));
        assert!(!doc.plain_text().contains("leaked"));
    }

    #[test]
    fn media_query_units_calc_and_resolution() {
        // 1000x500 viewport: 1vw=10px, 1vh=5px, 1vmin=5px,
        // 1vmax=10px, 1in=96px, 1em=16px.
        let env = MediaEnv {
            width: 1000.0,
            height: 500.0,
            dark: false,
            reduced_motion: false,
            resolution_dppx: 2.0,
        };
        let matches = |q: &str| parse_media_query_list(q).matches(&env);
        // Viewport units (previously unsupported in queries).
        assert!(matches("(min-width: 50vw)"));
        assert!(matches("(max-width: 100vw)"));
        assert!(!matches("(min-width: 101vw)"));
        assert!(matches("(min-height: 100vh)"));
        assert!(matches("(width: 200vmin)"));
        assert!(matches("(width: 100vmax)"));
        assert!(matches("(min-width: 50svw) and (min-width: 50dvw)"));
        // Absolute + font-relative units.
        assert!(matches("(min-width: 10in)")); // 960px
        assert!(!matches("(min-width: 11in)"));
        assert!(matches("(min-width: 25cm)")); // ~944.9px
        assert!(matches("(min-width: 250mm)"));
        assert!(matches("(min-width: 700pt)")); // ~933.3px
        assert!(matches("(min-width: 60pc)")); // 960px
        assert!(matches("(min-width: 60em)")); // 960px
        assert!(matches("(min-width: 60rem)"));
        // calc/min/max/clamp arithmetic with type rules.
        assert!(matches("(min-width: calc(100vw - 10px))"));
        assert!(matches("(min-width: calc(50vw + 25vh))")); // 625px
        assert!(matches("(min-width: calc(2 * 400px))"));
        assert!(matches("(min-width: calc(1600px / 2))"));
        assert!(matches("(min-width: min(200vw, 900px))"));
        assert!(matches("(min-width: max(10px, 90vw))"));
        assert!(matches("(min-width: clamp(100px, 50vw, 900px))"));
        assert!(!matches("(min-width: calc(100vw + 10px))"));
        // Invalid lengths never match: unitless nonzero,
        // percentage, ch/ex (unmodelled metrics), bad calc types.
        for bad in [
            "(min-width: 600)",
            "(min-width: 50%)",
            "(min-width: 60ch)",
            "(min-width: calc(100vw + 5))",
            "(min-width: calc(10px * 10px))",
            "(min-width: calc(10px / 0))",
            "(min-width: calc(10px / 2px))",
            "(min-width: bogus)",
        ] {
            assert!(!matches(bad), "{bad} must not match");
        }
        assert!(matches("(min-width: 0)"));
        // Resolution in dppx/x/dpi/dpcm against 2dppx.
        assert!(matches("(min-resolution: 2dppx)"));
        assert!(matches("(resolution: 2x)"));
        assert!(matches("(min-resolution: 192dpi)"));
        assert!(!matches("(min-resolution: 200dpi)"));
        assert!(matches("(max-resolution: 76dpcm)")); // ~2.01dppx
        assert!(matches("(resolution >= 1.5dppx)"));
        assert!(!matches("(min-resolution: 2)"));
    }

    #[test]
    fn media_query_range_syntax_exact_bounds() {
        let env = MediaEnv {
            width: 800.0,
            height: 600.0,
            dark: false,
            reduced_motion: false,
            resolution_dppx: 1.0,
        };
        let matches = |q: &str| parse_media_query_list(q).matches(&env);
        // Strict bounds are exact at the boundary, not
        // approximated to the inclusive bound.
        assert!(matches("(width >= 800px)"));
        assert!(!matches("(width > 800px)"));
        assert!(matches("(width > 799px)"));
        assert!(matches("(width <= 800px)"));
        assert!(!matches("(width < 800px)"));
        assert!(matches("(800px <= width)"));
        assert!(!matches("(800px < width)"));
        assert!(matches("(width = 800px)"));
        assert!(!matches("(width = 801px)"));
        // Double-ended ranges, both directions, mixed strictness.
        assert!(matches("(400px <= width <= 900px)"));
        assert!(matches("(900px >= width >= 400px)"));
        assert!(matches("(400px < width < 900px)"));
        assert!(!matches("(800px < width <= 900px)"));
        assert!(!matches("(400px <= width < 800px)"));
        assert!(!matches("(900px <= width <= 1200px)"));
        // Aspect-ratio and height ranges.
        assert!(matches("(aspect-ratio >= 4/3)"));
        assert!(!matches("(aspect-ratio > 4/3)"));
        assert!(matches("(1/1 <= aspect-ratio <= 2/1)"));
        assert!(matches("(min-aspect-ratio: 1.3)"));
        assert!(matches("(500px <= height <= 700px)"));
        // Malformed ranges never match.
        for bad in [
            "(400px <= width >= 900px)", // mixed directions
            "(width <= height)",
            "(400px <= 900px)",
            "(width >= )",
            "(>= width)",
        ] {
            assert!(!matches(bad), "{bad} must not match");
        }
    }

    #[test]
    fn media_query_or_not_and_nested_conditions() {
        let env = MediaEnv {
            width: 800.0,
            height: 600.0,
            dark: true,
            reduced_motion: false,
            resolution_dppx: 1.0,
        };
        let matches = |q: &str| parse_media_query_list(q).matches(&env);
        // `or` between parenthesized conditions.
        assert!(matches("(max-width: 100px) or (min-width: 700px)"));
        assert!(!matches("(max-width: 100px) or (max-width: 200px)"));
        assert!(matches(
            "screen and ((max-width: 100px) or (orientation: landscape))"
        ));
        // Condition-level not inside an and chain.
        assert!(matches("(min-width: 700px) and not (hover: none)"));
        assert!(!matches("(min-width: 700px) and not (hover: hover)"));
        assert!(matches("screen and not (prefers-color-scheme: light)"));
        // Whole-condition not, incl. De Morgan over `or`/`and`.
        assert!(matches("not (max-width: 100px)"));
        assert!(!matches("not (min-width: 700px)"));
        assert!(matches("not ((max-width: 100px) or (hover: none))"));
        assert!(!matches("not ((min-width: 700px) or (hover: none))"));
        assert!(matches("not ((min-width: 700px) and (hover: none))"));
        assert!(matches("(not (hover: none))"));
        // not + type + or: not(screen and (A or B)).
        assert!(matches(
            "not screen and ((max-width: 100px) or (hover: none))"
        ));
        assert!(!matches(
            "not screen and ((min-width: 700px) or (hover: none))"
        ));
        assert!(matches("not print and (min-width: 700px)"));
        // Unknown features/values are not rescued by `not`.
        assert!(!matches("(bogus-feature: 1)"));
        assert!(!matches("not (bogus-feature: 1)"));
        assert!(!matches("not (hover: bogus)"));
        assert!(!matches("only (min-width: 700px)"));
        // Boolean context and discrete environment features.
        assert!(matches("(width) and (height) and (hover) and (pointer)"));
        assert!(matches("(color) and (min-color: 8) and (color: 8)"));
        assert!(matches("(monochrome: 0) and (grid: 0)"));
        assert!(!matches("(monochrome)"));
        assert!(!matches("(grid)"));
        assert!(matches("(scripting: enabled) and (display-mode: browser)"));
        assert!(matches("(forced-colors: none) and not (forced-colors)"));
        assert!(matches("(prefers-reduced-motion: no-preference)"));
        assert!(!matches("(prefers-reduced-motion)"));
        assert!(matches("(any-hover: hover) and (any-pointer: fine)"));
        assert!(matches("(update: fast) and (overflow-block: scroll)"));
        // Comma list still ORs whole queries.
        assert!(matches("print, (min-width: 700px)"));
        assert!(!matches("print, (max-width: 100px)"));
    }

    #[test]
    fn media_query_conditions_drive_layout() {
        let html = r#"<html><head><style>
            body{margin:0} p{color:rgb(1,0,0)}
            @media (400px <= width <= 200vw) { p { color: rgb(2,0,0) } }
            @media (width > 100vw) { span { color: rgb(3,0,0) } }
            @media (max-width: 10px) or (min-width: calc(50vw + 10px)) {
              em { color: rgb(4,0,0) } }
            @media screen and not (hover: none) { b { color: rgb(5,0,0) } }
            @media (min-resolution: 2dppx) { i { color: rgb(6,0,0) } }
            </style></head><body><p>RangePara</p><span>StrictSpan</span>
            <em>OrEm</em><b>NotB</b><i>ResI</i></body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(text_color(&layout, "RangePara"), CssColor::rgb(2, 0, 0));
        assert_ne!(text_color(&layout, "StrictSpan"), CssColor::rgb(3, 0, 0));
        assert_eq!(text_color(&layout, "OrEm"), CssColor::rgb(4, 0, 0));
        assert_eq!(text_color(&layout, "NotB"), CssColor::rgb(5, 0, 0));
        assert_ne!(text_color(&layout, "ResI"), CssColor::rgb(6, 0, 0));
        // At 2dppx the resolution rule flips on.
        let mut doc = parse_html(html, "https://example.com/");
        doc.set_media_resolution(2.0);
        let layout = layout_document(&doc, 1280.0, 1.0, &approx_measure);
        assert_eq!(text_color(&layout, "ResI"), CssColor::rgb(6, 0, 0));
    }

    #[test]
    fn css_import_expands_relative_to_sheet() {
        let dir =
            std::env::temp_dir().join(format!("crabby-browser-import-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("extra.css"),
            "@import \"nested.css\"; p { color: rgb(21,0,0) }",
        )
        .unwrap();
        std::fs::write(dir.join("nested.css"), "span { color: rgb(22,0,0) }").unwrap();
        let base = format!("file://{}/page.html", dir.display());
        let html = "<html><head><style>@import \"extra.css\";\
                    p{background:rgb(23,0,0)}</style></head>\
                    <body><p>ImportPara</p><span>ImportSpan</span></body></html>";
        let mut doc = parse_html(html, &base);
        let (loaded, failed) = doc.load_external_stylesheets();
        assert_eq!((loaded, failed), (2, 0));
        let layout = layout_document(&doc, 900.0, 1.0, &approx_measure);
        assert_eq!(text_color(&layout, "ImportPara"), CssColor::rgb(21, 0, 0));
        assert_eq!(text_color(&layout, "ImportSpan"), CssColor::rgb(22, 0, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn css_import_layer_supports_and_media_conditions() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-browser-import-layer-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("layered.css"),
            "p { color: rgb(21,0,0) } @layer inner { p { background-color: rgb(22,0,0) } }",
        )
        .unwrap();
        std::fs::write(dir.join("skipped.css"), "span { color: rgb(23,0,0) }").unwrap();
        let base = format!("file://{}/page.html", dir.display());
        // The imported sheet joins layer `theme` (created by the
        // statement before the import, after `reset`), so its
        // rules beat `reset` but lose to unlayered style; the
        // supports() import is never fetched.
        let html = "<html><head><style>@layer reset, theme;\
                    @import \"layered.css\" layer(theme);\
                    @import \"skipped.css\" supports(bogus-prop: x);\
                    @layer reset { #a { color: rgb(1,0,0); background-color: rgb(2,0,0) } }\
                    p { background-color: rgb(3,0,0) }\
                    </style></head><body><p id=\"a\">ImportPara</p>\
                    <span>ImportSpan</span></body></html>";
        let mut doc = parse_html(html, &base);
        let (loaded, failed) = doc.load_external_stylesheets();
        assert_eq!((loaded, failed), (1, 0));
        let decls = computed_of(&doc, "a");
        assert_eq!(decl_value(&decls, "color"), "rgb(21, 0, 0)");
        // Unlayered background beats both layered backgrounds.
        assert_eq!(decl_value(&decls, "background-color"), "rgb(3, 0, 0)");
        let layout = layout_document(&doc, 900.0, 1.0, &approx_measure);
        assert_ne!(text_color(&layout, "ImportSpan"), CssColor::rgb(23, 0, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fragment_anchors_recorded_for_scroll() {
        let html = r#"<html><head><style>body{margin:0} .tall{height:400px}</style></head>
            <body><p id="top">TopPara</p><div class="tall"></div>
            <h2 id="section-two">SectionTwo</h2>
            <p><a name="legacy">LegacyAnchor</a></p>
            <p id="with space">SpacedId</p>
            <h2 id="section-two">DuplicateId</h2></body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(layout.anchor_y("top"), Some(0.0));
        let section = layout.anchor_y("section-two").expect("section anchor");
        assert!(section > 380.0, "section y {section}");
        assert!(layout.anchor_y("legacy").is_some());
        assert!(layout.anchor_y("with%20space").is_some());
        assert!(layout.anchor_y("missing").is_none());
    }

    fn fill_radii(layout: &Layout, color: CssColor) -> CornerRadii {
        layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Fill {
                    color: c, radii, ..
                } if *c == color => Some(*radii),
                _ => None,
            })
            .unwrap_or_else(|| panic!("fill {color:?}"))
    }

    #[test]
    fn border_radius_shorthand_expansion_and_slash() {
        let px = |v: f32| RadiusValue::Px(v);
        // 1 value: all corners.
        let r = parse_border_radius("10px", 16.0).expect("one");
        assert_eq!(r.corners, [(px(10.0), px(10.0)); 4]);
        // 2 values: TL/BR, TR/BL.
        let r = parse_border_radius("10px 20px", 16.0).expect("two");
        assert_eq!(
            r.corners,
            [
                (px(10.0), px(10.0)),
                (px(20.0), px(20.0)),
                (px(10.0), px(10.0)),
                (px(20.0), px(20.0))
            ]
        );
        // 3 values: TL, TR/BL, BR.
        let r = parse_border_radius("10px 20px 30px", 16.0).expect("three");
        assert_eq!(
            r.corners,
            [
                (px(10.0), px(10.0)),
                (px(20.0), px(20.0)),
                (px(30.0), px(30.0)),
                (px(20.0), px(20.0))
            ]
        );
        // 4 values + slash vertical list (elliptical).
        let r = parse_border_radius("10px 20px 30px 40px / 1px 2px", 16.0).expect("slash");
        assert_eq!(
            r.corners,
            [
                (px(10.0), px(1.0)),
                (px(20.0), px(2.0)),
                (px(30.0), px(1.0)),
                (px(40.0), px(2.0))
            ]
        );
        // Slash hugging its neighbors, percentages, em, zero.
        let r = parse_border_radius("50%/25%", 16.0).expect("pct slash");
        assert_eq!(
            r.corners,
            [(RadiusValue::Pct(50.0), RadiusValue::Pct(25.0)); 4]
        );
        let r = parse_border_radius("1em 0", 20.0).expect("em");
        assert_eq!(r.corners[0], (px(20.0), px(20.0)));
        assert_eq!(r.corners[1], (RadiusValue::Zero, RadiusValue::Zero));
        // Longhands: one value is circular, two elliptical.
        assert_eq!(
            parse_corner_radius("12px", 16.0),
            Some((px(12.0), px(12.0)))
        );
        assert_eq!(
            parse_corner_radius("12px 6px", 16.0),
            Some((px(12.0), px(6.0)))
        );
        // Invalid declarations reject whole. A calc() that
        // reduces to one component is valid now; a mixed
        // length-percentage sum is not storable as one radius.
        assert!(parse_border_radius("calc(10px)", 16.0).is_some());
        for bad in [
            "-4px",
            "10px 20px 30px 40px 50px",
            "calc(50% - 4px)",
            "10px /",
            "/ 10px",
            "10px / 20px / 30px",
            "banana",
            "",
        ] {
            assert_eq!(parse_border_radius(bad, 16.0), None, "{bad:?}");
        }
        assert_eq!(parse_corner_radius("1px 2px 3px", 16.0), None);
        assert_eq!(parse_corner_radius("-1px", 16.0), None);
    }

    #[test]
    fn border_radius_percentages_and_overlap_scaling() {
        // Percentages: horizontal against width, vertical
        // against height (50% / 25% on 200x100 -> 100x25).
        let r = parse_border_radius("50% / 25%", 16.0).unwrap();
        assert_eq!(r.resolve(200.0, 100.0).corners, [(100.0, 25.0); 4]);
        // Overlap: 150px on 200x100 overflows every side;
        // f = min(200/300, 100/300) = 1/3, so 50px everywhere
        // (CSS Backgrounds 3 section 4.5).
        let r = parse_border_radius("150px", 16.0).unwrap();
        assert_eq!(r.resolve(200.0, 100.0).corners, [(50.0, 50.0); 4]);
        // Asymmetric: only the top side overflows
        // (180+60 > 200), f = 200/240 scales every radius.
        let r = parse_border_radius("180px 60px 10px 10px / 20px", 16.0).unwrap();
        let resolved = r.resolve(200.0, 100.0);
        let f = 200.0 / 240.0;
        assert!((resolved.corners[0].0 - 180.0 * f).abs() < 0.001);
        assert!((resolved.corners[1].0 - 60.0 * f).abs() < 0.001);
        assert!((resolved.corners[2].0 - 10.0 * f).abs() < 0.001);
        assert!((resolved.corners[0].1 - 20.0 * f).abs() < 0.001);
        // No overflow: untouched. Zero on either axis squares
        // the corner.
        let r = parse_border_radius("30px 0px / 20px 40px", 16.0).unwrap();
        let resolved = r.resolve(200.0, 100.0);
        assert_eq!(resolved.corners[0], (30.0, 20.0));
        assert_eq!(resolved.corners[1], (0.0, 0.0));
        // Inner curve shrinks by the border width and squares
        // corners that do not exceed it.
        let inner = CornerRadii {
            corners: [(30.0, 20.0), (5.0, 20.0), (0.0, 0.0), (30.0, 8.0)],
        }
        .inset(10.0);
        assert_eq!(inner.corners[0], (20.0, 10.0));
        assert_eq!(inner.corners[1], (0.0, 0.0));
        assert_eq!(inner.corners[3], (0.0, 0.0));
    }

    #[test]
    fn corner_radii_contains_elliptical_corners() {
        let radii = CornerRadii {
            corners: [(80.0, 20.0); 4],
        };
        // Corner cutout vs just inside the ellipse.
        assert!(!radii.contains(0.0, 0.0, 200.0, 100.0, 2.0, 2.0));
        assert!(radii.contains(0.0, 0.0, 200.0, 100.0, 79.0, 2.0));
        assert!(radii.contains(0.0, 0.0, 200.0, 100.0, 5.0, 16.0));
        assert!(!radii.contains(0.0, 0.0, 200.0, 100.0, 198.0, 98.0));
        assert!(radii.contains(0.0, 0.0, 200.0, 100.0, 100.0, 50.0));
        assert!(!radii.contains(0.0, 0.0, 200.0, 100.0, 200.0, 50.0));
        // Square corners contain the rect corner.
        assert!(CornerRadii::ZERO.contains(0.0, 0.0, 200.0, 100.0, 0.0, 0.0));
    }

    #[test]
    fn border_radius_paints_background_and_border_ring() {
        let html = "<html><head><style>body{margin:0}\
            .card{width:200px;height:100px;background:red;\
            border:10px solid blue;border-radius:30px}\
            .plain{width:200px;height:50px;background:green;\
            border:4px solid blue}</style></head><body>\
            <div class=\"card\"></div><div class=\"plain\"></div>\
            </body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        // Background fill carries the resolved radii (border
        // box 220x120, no overlap scaling at 30px).
        assert_eq!(
            fill_radii(&layout, CssColor::rgb(255, 0, 0)).corners,
            [(30.0, 30.0); 4]
        );
        assert_eq!(
            fill_radii(&layout, CssColor::rgb(0, 128, 0)),
            CornerRadii::ZERO
        );
        // Rounded border is one ring item; the square border
        // keeps its four blue strips (4 fills + 1 ring).
        let rings: Vec<_> = layout
            .items
            .iter()
            .filter_map(|p| match p {
                Paint::Border {
                    width,
                    color,
                    radii,
                    ..
                } => Some((*width, *color, *radii)),
                _ => None,
            })
            .collect();
        assert_eq!(rings.len(), 1);
        assert_eq!(rings[0].0, 10.0);
        assert_eq!(rings[0].1, CssColor::rgb(0, 0, 255));
        assert_eq!(rings[0].2.corners, [(30.0, 30.0); 4]);
        let blue_fills = layout
            .items
            .iter()
            .filter(
                |p| matches!(p, Paint::Fill { color, .. } if *color == CssColor::rgb(0, 0, 255)),
            )
            .count();
        assert_eq!(blue_fills, 4, "square border strips unchanged");
        // Longhand after shorthand overrides one corner;
        // logical longhand maps LTR; invalid later declaration
        // leaves the earlier value in place.
        let html = "<html><head><style>body{margin:0}\
            .a{width:200px;height:100px;background:red;border-radius:10px;\
            border-top-left-radius:30px 12px;\
            border-end-end-radius:44px;\
            border-radius:-9px}</style></head><body>\
            <div class=\"a\"></div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        assert_eq!(
            fill_radii(&layout, CssColor::rgb(255, 0, 0)).corners,
            [(30.0, 12.0), (10.0, 10.0), (44.0, 44.0), (10.0, 10.0)]
        );
        // Zoom scales resolved radii with the display list.
        let doc = parse_html(html, "https://example.com/");
        let layout = layout_document_viewport(
            &doc,
            1600.0,
            1200.0,
            2.0,
            &approx_measure,
            &FormState::default(),
        );
        assert_eq!(
            fill_radii(&layout, CssColor::rgb(255, 0, 0)).corners[0],
            (60.0, 24.0)
        );
    }

    #[test]
    fn overflow_hidden_clips_to_rounded_padding_box() {
        let html = "<html><head><style>body{margin:0}\
            .clip{width:200px;height:100px;padding:10px;\
            border:5px solid black;border-radius:40px;\
            overflow:hidden;background:yellow}\
            .kid{width:400px;height:300px;background:red}</style></head><body>\
            <div class=\"clip\"><div class=\"kid\">KidText</div></div>\
            </body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("kid clip");
        // Bounding rect is the padding box (5,5,220,120); the
        // shape is the same box with inner radii 40-5=35.
        assert_eq!((clip.x, clip.y, clip.w, clip.h), (5.0, 5.0, 220.0, 120.0));
        let shapes: Vec<_> = clip.rounded_shapes().collect();
        assert_eq!(shapes.len(), 1);
        assert_eq!(
            (shapes[0].x, shapes[0].y, shapes[0].w, shapes[0].h),
            (5.0, 5.0, 220.0, 120.0)
        );
        assert_eq!(shapes[0].radii.corners, [(35.0, 35.0); 4]);
        assert!(shapes[0].clip_x && shapes[0].clip_y);
        // Corner cutout does not contain; edge-center does.
        assert!(!clip.contains(7.0, 7.0));
        assert!(clip.contains(40.0, 7.0));
        assert!(clip.contains(115.0, 65.0));
        // Text inside carries the same rounded clip.
        let text_clip = text_clip(&layout, "KidText").expect("text clip");
        assert_eq!(text_clip, clip);
        // The box's own background is not clipped by its own
        // overflow and rounds at the outer 40px curve.
        assert_eq!(fill_clip(&layout, CssColor::rgb(255, 255, 0)), None);
        assert_eq!(
            fill_radii(&layout, CssColor::rgb(255, 255, 0)).corners,
            [(40.0, 40.0); 4]
        );
        // Visible overflow: background rounds, kid spills
        // unclipped.
        let html = html.replace("overflow:hidden", "overflow:visible");
        let (_doc, layout) = laid_out(&html, "https://example.com/");
        assert_eq!(fill_clip(&layout, CssColor::rgb(255, 0, 0)), None);
        assert_eq!(
            fill_radii(&layout, CssColor::rgb(255, 255, 0)).corners,
            [(40.0, 40.0); 4]
        );
    }

    #[test]
    fn overflow_auto_scroll_clip_and_one_axis_rounded() {
        for (overflow, scrolls) in [("auto", true), ("scroll", true), ("clip", false)] {
            let html = format!(
                "<html><head><style>body{{margin:0}}\
                 .box{{width:200px;height:100px;border-radius:36px;\
                 overflow:{overflow};background:yellow}}\
                 .kid{{width:400px;height:300px;background:red}}</style></head><body>\
                 <div class=\"box\"><div class=\"kid\"></div></div></body></html>"
            );
            let layout = laid_out_scroll(&html, &ScrollState::default());
            let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("kid clip");
            let shapes: Vec<_> = clip.rounded_shapes().collect();
            assert_eq!(shapes.len(), 1, "{overflow}");
            assert_eq!(shapes[0].radii.corners, [(36.0, 36.0); 4], "{overflow}");
            assert!(!clip.contains(3.0, 3.0), "{overflow} corner cut");
            if scrolls {
                assert_eq!(layout.scroll_boxes.len(), 1, "{overflow}");
                let b = &layout.scroll_boxes[0];
                assert_eq!(b.radii.corners, [(36.0, 36.0); 4], "{overflow}");
                assert!(!b.contains(3.0, 3.0), "{overflow} bar corner miss");
                assert!(b.contains(100.0, 50.0));
            } else {
                assert!(layout.scroll_boxes.is_empty(), "clip never scrolls");
            }
        }
        // One-axis: overflow-x:clip + overflow-y:visible cuts
        // the curve only inside the box vertically; content
        // above the box on the visible axis is untouched.
        let html = "<html><head><style>body{margin:0}\
            .box{width:200px;height:100px;border-radius:40px;\
            overflow-x:clip;overflow-y:visible;background:yellow}\
            .kid{position:relative;top:-60px;width:400px;height:300px;\
            background:red}</style></head><body>\
            <div class=\"box\"><div class=\"kid\"></div></div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("kid clip");
        let shape = clip.rounded_shapes().next().expect("shape");
        assert!(shape.clip_x && !shape.clip_y);
        assert!(!clip.contains(3.0, 3.0), "corner cut inside box");
        assert!(clip.contains(3.0, -50.0), "visible axis spills");
        assert!(!clip.contains(250.0, 50.0), "clipped axis cuts");
    }

    #[test]
    fn nested_rounded_clips_and_inline_block_and_root() {
        // Nested rounded overflow boxes: both shapes ride the
        // kid clip, innermost first.
        let html = "<html><head><style>body{margin:0}\
            .outer{width:300px;height:200px;border-radius:48px;\
            overflow:hidden;background:yellow}\
            .inner{width:200px;height:120px;margin:20px;\
            border-radius:30px;overflow:hidden;background:green}\
            .kid{width:400px;height:300px;background:red}</style></head><body>\
            <div class=\"outer\"><div class=\"inner\">\
            <div class=\"kid\"></div></div></div></body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("kid clip");
        let radii: Vec<_> = clip
            .rounded_shapes()
            .map(|shape| shape.radii.corners[0])
            .collect();
        assert_eq!(radii, vec![(30.0, 30.0), (48.0, 48.0)]);
        assert!(!clip.contains(22.0, 22.0), "inner corner cut");
        // Inline-block chip: rounded overflow clip in the line.
        let html = "<html><head><style>body{margin:0}\
            .chip{display:inline-block;width:120px;height:40px;\
            border-radius:20px;overflow:hidden;background:yellow}\
            .kid{width:300px;height:80px;background:red}</style></head><body>\
            <p>Before <span class=\"chip\"><div class=\"kid\"></div></span> after</p>\
            </body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("chip kid clip");
        let shape = clip.rounded_shapes().next().expect("chip shape");
        assert_eq!(shape.radii.corners, [(20.0, 20.0); 4]);
        assert!(!clip.contains(shape.x + 2.0, shape.y + 2.0));
        assert!(clip.contains(shape.x + 60.0, shape.y + 20.0));
        // Root: html overflow:hidden + radius rounds the
        // viewport clip and reports viewport radii.
        let html = "<html><head><style>\
            html{overflow:hidden;border-radius:36px}\
            body{margin:0}.kid{width:900px;height:700px;background:red}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 800.0, 600.0, &ScrollState::default());
        assert_eq!(layout.viewport_radii.corners, [(36.0, 36.0); 4]);
        let clip = fill_clip(&layout, CssColor::rgb(255, 0, 0)).expect("root clip");
        assert!(!clip.contains(3.0, 3.0));
        assert!(clip.contains(400.0, 300.0));
        // Body as propagation source rounds it too.
        let html = "<html><head><style>body{margin:0;overflow:hidden;\
            border-radius:24px}.kid{width:900px;height:700px;\
            background:red}</style></head><body>\
            <div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 800.0, 600.0, &ScrollState::default());
        assert_eq!(layout.viewport_radii.corners, [(24.0, 24.0); 4]);
        // No hidden viewport axis: no viewport rounding.
        let html = "<html><head><style>html{border-radius:36px}\
            body{margin:0}.kid{height:50px;background:red}\
            </style></head><body><div class=\"kid\"></div></body></html>";
        let layout = laid_out_vp(html, 800.0, 600.0, &ScrollState::default());
        assert_eq!(layout.viewport_radii, CornerRadii::ZERO);
    }

    #[test]
    fn replaced_and_control_content_clip_to_radius() {
        // Avatar image: 50% radius clips the image paint to a
        // circle even with visible overflow.
        let html = "<html><head><style>body{margin:0}\
            img{width:100px;height:100px;border-radius:50%}\
            input{width:160px;height:36px;border-radius:18px}\
            </style></head><body>\
            <img alt=\"avatar\"><input type=\"text\" value=\"hi\">\
            </body></html>";
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let image_clip = layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Image { clip, .. } => Some(*clip),
                _ => None,
            })
            .expect("image paint")
            .expect("image rounded clip");
        let shape = image_clip.rounded_shapes().next().expect("shape");
        assert_eq!(shape.radii.corners, [(50.0, 50.0); 4]);
        assert!(!image_clip.contains(shape.x + 3.0, shape.y + 3.0));
        assert!(image_clip.contains(shape.x + 50.0, shape.y + 50.0));
        let control_clip = layout
            .items
            .iter()
            .find_map(|p| match p {
                Paint::Control { clip, .. } => Some(*clip),
                _ => None,
            })
            .expect("control paint")
            .expect("control rounded clip");
        let shape = control_clip.rounded_shapes().next().expect("shape");
        assert_eq!(shape.radii.corners, [(18.0, 18.0); 4]);
    }
    #[test]
    fn keyframes_collected_and_animation_specs_cascade() {
        let sheet = parse_css(
            "@keyframes fade { from { opacity: 0 } to { opacity: 1 } } \
             @media (min-width: 1px) { @keyframes slide { to { left: 10px } } } \
             .a { animation: fade 1s linear; transition: opacity 200ms; } \
             @supports (animation: fade 1s) { .b { color: rgb(1,2,3) } }",
        );
        assert_eq!(sheet.keyframes.len(), 2);
        assert_eq!(sheet.keyframes[0].name, "fade");
        assert_eq!(sheet.keyframes[0].frames.len(), 2);
        // @supports knows the animation properties now.
        assert!(sheet
            .rules
            .iter()
            .any(|r| r.declarations.iter().any(|(n, _)| n == "color")));
        let mut style = ComputedStyle::default();
        apply_declarations(
            &mut style,
            &parse_declarations(
                "animation: fade 1s linear infinite; animation-delay: -250ms; \
                 transition: opacity 200ms ease-in, left 1s; \
                 --dur: 3s; animation-duration: var(--dur)",
            ),
            &[],
        );
        assert_eq!(style.animations.len(), 1);
        assert_eq!(style.animations[0].name.as_deref(), Some("fade"));
        assert_eq!(style.animations[0].duration_ms, 3000.0);
        assert_eq!(style.animations[0].delay_ms, -250.0);
        assert_eq!(style.transitions.len(), 2);
        assert_eq!(style.transitions[0].property, "opacity");
        // Invalid shorthand dropped, previous value kept.
        apply_declarations(&mut style, &parse_declarations("animation: fade -1s"), &[]);
        assert_eq!(style.animations[0].duration_ms, 3000.0);
    }
    #[test]
    fn generated_content_opacity_and_text_transform() {
        let html = r#"<html><head><style>
            body{margin:0}
            .note::before{content:"Note: ";color:rgb(9,9,9)}
            .note::after{content:" (done)"}
            .tag::before{content:"[" attr(data-kind) "] "}
            .none::before{content:none}
            .shout{text-transform:uppercase}
            .faded{opacity:0.5;background:rgb(10,20,30)}
            .nested{opacity:50%}
            </style></head><body>
            <p class="note">BodyText</p>
            <p class="tag" data-kind="news">Tagged</p>
            <p class="none">Plain</p>
            <p class="shout">quiet words</p>
            <div class="faded"><p>FadedText</p></div>
            <div class="nested"><p class="nested">QuarterText</p></div>
            </body></html>"#;
        let (_doc, layout) = laid_out(html, "https://example.com/");
        let texts: Vec<&str> = layout
            .items
            .iter()
            .filter_map(|p| match p {
                Paint::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert!(texts.contains(&"Note:"), "{texts:?}");
        assert!(texts.contains(&"(done)"), "{texts:?}");
        assert!(texts.contains(&"[news]"), "{texts:?}");
        assert!(
            texts.contains(&"QUIET") && texts.contains(&"WORDS"),
            "{texts:?}"
        );
        // Opacity fades text alpha and background alpha.
        assert_eq!(text_color(&layout, "FadedText").a, 127);
        assert!(layout.items.iter().any(|p| matches!(
            p,
            Paint::Fill { color, .. } if color.r == 10 && color.a == 127
        )));
        // Nested opacity accumulates (50% of 50%).
        assert_eq!(text_color(&layout, "QuarterText").a, 63);
    }
}
