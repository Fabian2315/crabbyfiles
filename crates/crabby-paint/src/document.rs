//! Layered document model for Crabby Paint: named layers with
//! visibility, opacity and blend modes, a rectangular selection
//! with copy/cut/paste, and a bounded document undo history.
//!
//! Layers composite bottom-to-top over transparency. The bottom
//! layer normally starts opaque (the page); upper layers start
//! transparent so the eraser can genuinely erase to transparency
//! there. Flattening produces the single [`Canvas`] that PNG/BMP
//! export writes, so exports always match what the editor shows.
//!
//! Blend modes are per-channel arithmetic (Normal, Multiply, Screen,
//! Overlay, Darken, Lighten, Difference, Exclusion, Hard/Soft Light,
//! Color Dodge/Burn). Layers may carry a grayscale mask (255 = fully
//! shown, 0 = hidden) honoured by flatten/merge and transformed with
//! the layer.
//!
//! Editable text: a layer also carries retained [`TextObject`]s
//! (content, position, family/size/bold/colour). Each object keeps a
//! cropped raster rendered from that model by `text_tool`; flatten
//! composites the raster over its layer's pixels (so layer opacity,
//! blend and mask apply to text exactly as they did when text was
//! rasterized into the layer), and the raster is baked into pixels
//! only on merge-down / mask-apply / export flattening. Re-editing
//! replaces the model + raster, so old glyphs never linger. Honest
//! Adjustment layers ([`Adjustment`]) apply non-destructively to
//! the composite beneath them at flatten time, gated by the layer's
//! visibility, opacity and mask, so layers below (including their
//! retained text) stay editable and the adjustment can be hidden,
//! retuned, reordered or deleted. Destructive adjustments still
//! exist in the GUI and do not affect retained text objects.
//! An adjustment layer's blend mode blends the adjusted composite
//! with the composite beneath it (Normal lerps it in), gated by
//! opacity x mask; neighbourhood adjustments (blur/sharpen/
//! emboss/edge/pixelate) and auto-levels (which reads the whole
//! composite-beneath histogram at flatten time, never baked in
//! until merge-down) work as adjustment layers too. Honest
//! limits: an adjustment layer holds no pixels or text of its
//! own, and document
//! flip/rotate reposition text objects
//! but keep glyphs upright/readable rather than mirroring/rotating
//! them; brush/eraser paint the layer beneath text objects.

use crate::canonical::is_invisible_name_char;
use crate::canvas::{
    blend_over, hsv_to_argb, rgb_to_hsv, sanitize_gamma, sanitize_levels,
    sanitize_posterize_levels, Canvas, SelectionTransform,
};

/// How a layer combines with the composite beneath it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlendMode {
    Normal,
    Multiply,
    Screen,
    Overlay,
    Darken,
    Lighten,
    Difference,
    Exclusion,
    HardLight,
    SoftLight,
    ColorDodge,
    ColorBurn,
}

impl BlendMode {
    pub const ALL: [BlendMode; 12] = [
        BlendMode::Normal,
        BlendMode::Multiply,
        BlendMode::Screen,
        BlendMode::Overlay,
        BlendMode::Darken,
        BlendMode::Lighten,
        BlendMode::Difference,
        BlendMode::Exclusion,
        BlendMode::HardLight,
        BlendMode::SoftLight,
        BlendMode::ColorDodge,
        BlendMode::ColorBurn,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BlendMode::Normal => "Normal",
            BlendMode::Multiply => "Multiply",
            BlendMode::Screen => "Screen",
            BlendMode::Overlay => "Overlay",
            BlendMode::Darken => "Darken",
            BlendMode::Lighten => "Lighten",
            BlendMode::Difference => "Difference",
            BlendMode::Exclusion => "Exclusion",
            BlendMode::HardLight => "Hard Light",
            BlendMode::SoftLight => "Soft Light",
            BlendMode::ColorDodge => "Color Dodge",
            BlendMode::ColorBurn => "Color Burn",
        }
    }
    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|m| *m == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
    fn channel(self, dst: u32, src: u32) -> u32 {
        // Rounded division by 255 throughout: truncating made
        // neutral elements one step off (Overlay/HardLight
        // with mid-grey over mid-grey gave 129, not 128).
        let div255 = |n: u32| (n + 127) / 255;
        match self {
            BlendMode::Normal => src,
            BlendMode::Multiply => div255(dst * src),
            BlendMode::Screen => 255 - div255((255 - dst) * (255 - src)),
            BlendMode::Overlay => {
                if dst < 128 {
                    div255(2 * dst * src)
                } else {
                    255 - div255(2 * (255 - dst) * (255 - src))
                }
            }
            BlendMode::Darken => dst.min(src),
            BlendMode::Lighten => dst.max(src),
            BlendMode::Difference => dst.abs_diff(src),
            BlendMode::Exclusion => {
                // dst + src - 2*dst*src/255, in u32 (max 510 fits).
                (dst + src).saturating_sub(div255(2 * dst * src)).min(255)
            }
            BlendMode::HardLight => {
                if src < 128 {
                    div255(2 * dst * src)
                } else {
                    255 - div255(2 * (255 - dst) * (255 - src))
                }
            }
            BlendMode::SoftLight => {
                let d = dst as f32 / 255.0;
                let s = src as f32 / 255.0;
                let out = if s <= 0.5 {
                    d - (1.0 - 2.0 * s) * d * (1.0 - d)
                } else {
                    let g = if d <= 0.25 {
                        ((16.0 * d - 12.0) * d + 4.0) * d
                    } else {
                        d.sqrt()
                    };
                    d + (2.0 * s - 1.0) * (g - d)
                };
                (out.clamp(0.0, 1.0) * 255.0).round() as u32
            }
            BlendMode::ColorDodge => {
                if src >= 255 {
                    255
                } else {
                    let denom = 255 - src;
                    ((dst * 255 + denom / 2) / denom).min(255)
                }
            }
            BlendMode::ColorBurn => {
                if src == 0 {
                    0
                } else {
                    255 - (((255 - dst) * 255 + src / 2) / src).min(255)
                }
            }
        }
    }
}

/// Layer opacity as a sanitised value, for callers who
/// explicitly want clamping. Consumers refuse an opacity
/// outside 0..=1 instead of applying this silently
/// (proof21).
pub fn sanitized_opacity(opacity: f32) -> f32 {
    if opacity.is_finite() {
        opacity.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Blend one layer pixel over the composite beneath it,
/// honouring layer opacity (0..=1) and the layer pixel's
/// own alpha. An opacity outside 0..=1 reads transparent
/// black (proof21) rather than a clamped/invisible blend
/// reported as the requested one.
pub fn blend_layer_pixel(dst: u32, src: u32, opacity: f32, mode: BlendMode) -> u32 {
    if !(0.0..=1.0).contains(&opacity) {
        return 0;
    }
    let src_a = ((src >> 24) & 0xff) as f32 * opacity;
    if src_a <= 0.5 {
        return if dst >> 24 == 0 { 0 } else { dst };
    }
    if mode == BlendMode::Normal {
        let a = src_a.round() as u32;
        return blend_over(dst, (src & 0x00ff_ffff) | (a << 24));
    }
    // W3C compositing/blending in premultiplied form:
    //   co = as(1-ab)Cs + as*ab*B(Cb,Cs) + (1-as)ab*Cb
    //   ao = as + ab - as*ab,  Co = co/ao
    // The stored RGB of a (nearly) transparent backdrop
    // therefore cannot contaminate the result.
    let a_s = src_a / 255.0;
    let a_b = ((dst >> 24) & 0xff) as f32 / 255.0;
    let a_o = a_s + a_b - a_s * a_b;
    if a_o <= 0.0 {
        return 0;
    }
    let chan = |shift: u32| -> u32 {
        let d = ((dst >> shift) & 0xff) as f32 / 255.0;
        let src_c = ((src >> shift) & 0xff) as f32 / 255.0;
        let blended = mode.channel(
            ((dst >> shift) & 0xff) as u32,
            ((src >> shift) & 0xff) as u32,
        ) as f32
            / 255.0;
        let co = a_s * (1.0 - a_b) * src_c + a_s * a_b * blended + (1.0 - a_s) * a_b * d;
        (co / a_o * 255.0).round().clamp(0.0, 255.0) as u32
    };
    let out_a = (a_o * 255.0).round().clamp(0.0, 255.0) as u32;
    (out_a << 24) | (chan(16) << 16) | (chan(8) << 8) | chan(0)
}

/// A non-destructive adjustment carried by an
/// adjustment layer: at flatten time it transforms the
/// composite of everything beneath it instead of contributing
/// pixels of its own. [`Adjustment::sanitized`] clamps
/// parameters for callers who explicitly want that;
/// consumers refuse an adjustment whose parameters are
/// outside their documented ranges instead of applying a
/// sanitised different effect (proof21).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Adjustment {
    Invert,
    Grayscale,
    Sepia,
    /// Brightness -1..=1, contrast 0..=3 (1 = unchanged),
    /// matching `Canvas::adjust_brightness_contrast`.
    BrightnessContrast {
        brightness: f32,
        contrast: f32,
    },
    /// Saturation scale (0 = grayscale, 1 = unchanged),
    /// matching `Canvas::adjust_saturation`.
    Saturation {
        scale: f32,
    },
    /// Hue rotation in degrees (any finite value, wrapped).
    HueShift {
        degrees: f32,
    },
    /// Levels stretch: input `black`..=`white` (0..=1) maps
    /// to 0..=1 per channel, matching
    /// `Canvas::adjust_levels`.
    Levels {
        black: f32,
        white: f32,
    },
    /// Gamma correction (`v^(1/gamma)`, 0.1..=10; above 1
    /// brightens midtones), matching `Canvas::adjust_gamma`.
    Gamma {
        gamma: f32,
    },
    /// Quantize each channel to `levels` values (2..=255),
    /// matching `Canvas::posterize`.
    Posterize {
        levels: u32,
    },
    /// Luma at/above `level` (0..=255) to white, below to
    /// black, matching `Canvas::threshold`.
    Threshold {
        level: u32,
    },
    /// 3x3 premultiplied box blur, matching `Canvas::blur`.
    /// Neighbourhood kind: see [`Adjustment::apply_to_canvas`].
    Blur,
    /// 3x3 sharpen, matching `Canvas::sharpen`.
    Sharpen,
    /// Directional relief, matching `Canvas::emboss`.
    Emboss,
    /// Sobel edge magnitude, matching `Canvas::edge_detect`.
    EdgeDetect,
    /// Block-average mosaic, matching `Canvas::pixelate`
    /// (`block` clamped to 2..=256).
    Pixelate {
        block: u32,
    },
    /// Histogram stretch of the composite beneath, matching
    /// `Canvas::auto_levels` (`clip_fraction` clamped to
    /// 0..=0.25). Recomputed at every flatten, so edits below
    /// re-stretch; a flat/empty composite is left unchanged.
    AutoLevels {
        clip_fraction: f32,
    },
    /// Separable Gaussian blur, matching
    /// `Canvas::gaussian_blur` (`sigma` clamped 0.1..=32).
    GaussianBlur {
        sigma: f32,
    },
    /// Median despeckle, matching `Canvas::median_filter`
    /// (`radius` clamped 1..=3).
    Median {
        radius: u32,
    },
    /// Radial darkening, matching `Canvas::vignette`
    /// (both clamped 0..=1; position-dependent, so also a
    /// whole-canvas kind).
    Vignette {
        strength: f32,
        feather: f32,
    },
}

impl Adjustment {
    pub fn label(self) -> &'static str {
        match self {
            Adjustment::Invert => "Invert",
            Adjustment::Grayscale => "Grayscale",
            Adjustment::Sepia => "Sepia",
            Adjustment::BrightnessContrast { .. } => "Brightness/Contrast",
            Adjustment::Saturation { .. } => "Saturation",
            Adjustment::HueShift { .. } => "Hue Shift",
            Adjustment::Levels { .. } => "Levels",
            Adjustment::Gamma { .. } => "Gamma",
            Adjustment::Posterize { .. } => "Posterize",
            Adjustment::Threshold { .. } => "Threshold",
            Adjustment::Blur => "Blur",
            Adjustment::Sharpen => "Sharpen",
            Adjustment::Emboss => "Emboss",
            Adjustment::EdgeDetect => "Edge Detect",
            Adjustment::Pixelate { .. } => "Pixelate",
            Adjustment::AutoLevels { .. } => "Auto Levels",
            Adjustment::GaussianBlur { .. } => "Gaussian Blur",
            Adjustment::Median { .. } => "Median",
            Adjustment::Vignette { .. } => "Vignette",
        }
    }

    /// Clamp parameters to their documented ranges; non-finite
    /// values fall back to the identity for that parameter.
    pub fn sanitized(self) -> Self {
        let finite = |v: f32, fallback: f32| if v.is_finite() { v } else { fallback };
        match self {
            Adjustment::BrightnessContrast {
                brightness,
                contrast,
            } => Adjustment::BrightnessContrast {
                brightness: finite(brightness, 0.0).clamp(-1.0, 1.0),
                contrast: finite(contrast, 1.0).clamp(0.0, 3.0),
            },
            Adjustment::Saturation { scale } => Adjustment::Saturation {
                scale: finite(scale, 1.0).clamp(0.0, 4.0),
            },
            Adjustment::HueShift { degrees } => Adjustment::HueShift {
                // rem_euclid of a tiny negative rounds to
                // exactly 360.0, which is not in [0, 360):
                // the project encoder stored it and the
                // strict decoder then refused its own file
                // (proof round 14).
                degrees: {
                    let d = finite(degrees, 0.0).rem_euclid(360.0);
                    if d >= 360.0 {
                        0.0
                    } else {
                        d
                    }
                },
            },
            Adjustment::Levels { black, white } => {
                let (black, white) = sanitize_levels(finite(black, 0.0), finite(white, 1.0));
                Adjustment::Levels { black, white }
            }
            Adjustment::Gamma { gamma } => Adjustment::Gamma {
                gamma: sanitize_gamma(finite(gamma, 1.0)),
            },
            Adjustment::Posterize { levels } => Adjustment::Posterize {
                levels: sanitize_posterize_levels(levels),
            },
            Adjustment::Threshold { level } => Adjustment::Threshold {
                level: level.min(255),
            },
            Adjustment::Pixelate { block } => Adjustment::Pixelate {
                block: block.clamp(2, 256),
            },
            Adjustment::AutoLevels { clip_fraction } => Adjustment::AutoLevels {
                clip_fraction: finite(clip_fraction, 0.0).clamp(0.0, 0.25),
            },
            Adjustment::GaussianBlur { sigma } => Adjustment::GaussianBlur {
                sigma: finite(sigma, 1.0).clamp(0.1, 32.0),
            },
            Adjustment::Median { radius } => Adjustment::Median {
                radius: radius.clamp(1, 3),
            },
            Adjustment::Vignette { strength, feather } => Adjustment::Vignette {
                strength: finite(strength, 0.0).clamp(0.0, 1.0),
                feather: finite(feather, 0.5).clamp(0.0, 1.0),
            },
            other => other,
        }
    }

    /// True when every parameter is already in its
    /// documented range (hue shift: any finite angle, which
    /// wraps exactly). The producer invariant consumers
    /// require (proof21).
    pub(crate) fn is_valid(self) -> bool {
        match self {
            Adjustment::HueShift { degrees } => degrees.is_finite(),
            other => other.sanitized() == other,
        }
    }

    /// True for kinds that read neighbouring pixels (or the
    /// whole histogram) and therefore only take effect through
    /// [`Adjustment::apply_to_canvas`]; `apply_pixel` is the
    /// identity for them, never a fake per-pixel approximation.
    pub fn is_neighbourhood(self) -> bool {
        matches!(
            self,
            Adjustment::Blur
                | Adjustment::Sharpen
                | Adjustment::Emboss
                | Adjustment::EdgeDetect
                | Adjustment::Pixelate { .. }
                | Adjustment::AutoLevels { .. }
                | Adjustment::GaussianBlur { .. }
                | Adjustment::Median { .. }
                | Adjustment::Vignette { .. }
        )
    }

    /// Transform one ARGB pixel; alpha is always preserved.
    /// The arithmetic mirrors the destructive `Canvas`
    /// adjustments exactly (a test pins the equivalence), so
    /// an adjustment layer at full opacity over one layer
    /// flattens to the same pixels the destructive button
    /// would have produced.
    pub fn apply_pixel(self, px: u32) -> u32 {
        if !self.is_valid() {
            // Refusal sentinel (proof21), not the sanitised
            // effect and not identity.
            return 0;
        }
        // Fully transparent stays canonical transparent
        // black, matching the destructive Canvas ops
        // (proof round 5).
        if px >> 24 == 0 {
            return 0;
        }
        let alpha = px & 0xff00_0000;
        let (r, g, b) = (
            ((px >> 16) & 0xff) as f32,
            ((px >> 8) & 0xff) as f32,
            (px & 0xff) as f32,
        );
        let pack = |r: f32, g: f32, b: f32| {
            alpha
                | ((r.clamp(0.0, 255.0).round() as u32) << 16)
                | ((g.clamp(0.0, 255.0).round() as u32) << 8)
                | (b.clamp(0.0, 255.0).round() as u32)
        };
        match self {
            Adjustment::Invert => alpha | (!px & 0x00ff_ffff),
            Adjustment::Grayscale => {
                let lum = (0.2126 * r + 0.7152 * g + 0.0722 * b).round();
                pack(lum, lum, lum)
            }
            Adjustment::Sepia => {
                // Canvas::sepia truncates instead of rounding;
                // keep that so the equivalence test is exact.
                let trunc = |v: f32| v.clamp(0.0, 255.0) as u32;
                alpha
                    | (trunc(0.393 * r + 0.769 * g + 0.189 * b) << 16)
                    | (trunc(0.349 * r + 0.686 * g + 0.168 * b) << 8)
                    | trunc(0.272 * r + 0.534 * g + 0.131 * b)
            }
            Adjustment::BrightnessContrast {
                brightness,
                contrast,
            } => {
                let adj = |v: f32| {
                    (((v / 255.0 - 0.5) * contrast + 0.5 + brightness).clamp(0.0, 1.0) * 255.0)
                        .round()
                };
                pack(adj(r), adj(g), adj(b))
            }
            Adjustment::Saturation { scale } => {
                let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
                let adj = |v: f32| (lum + (v - lum) * scale).clamp(0.0, 255.0).round();
                pack(adj(r), adj(g), adj(b))
            }
            Adjustment::HueShift { degrees } => {
                let (hue, sat, val) = rgb_to_hsv(r as u32, g as u32, b as u32);
                alpha | (hsv_to_argb(hue + degrees, sat, val) & 0x00ff_ffff)
            }
            Adjustment::Levels { black, white } => {
                let adj = |v: f32| {
                    (((v / 255.0 - black) / (white - black)).clamp(0.0, 1.0) * 255.0).round()
                };
                pack(adj(r), adj(g), adj(b))
            }
            Adjustment::Gamma { gamma } => {
                let inv = 1.0 / gamma;
                let adj = |v: f32| (v / 255.0).powf(inv) * 255.0;
                pack(adj(r), adj(g), adj(b))
            }
            Adjustment::Posterize { levels } => {
                let step = 255.0 / (levels - 1) as f32;
                let adj = |v: f32| (v / step).round() * step;
                pack(adj(r), adj(g), adj(b))
            }
            Adjustment::Threshold { level } => {
                let lum = (0.2126 * r + 0.7152 * g + 0.0722 * b).round();
                let v = if lum >= level as f32 { 255.0 } else { 0.0 };
                pack(v, v, v)
            }
            // Neighbourhood kinds have no per-pixel form.
            Adjustment::Blur
            | Adjustment::Sharpen
            | Adjustment::Emboss
            | Adjustment::EdgeDetect
            | Adjustment::Pixelate { .. }
            | Adjustment::AutoLevels { .. }
            | Adjustment::GaussianBlur { .. }
            | Adjustment::Median { .. }
            | Adjustment::Vignette { .. } => px,
        }
    }

    /// Apply to a whole canvas in place (flatten, merge-down
    /// baking, destructive GUI path). Neighbourhood kinds run
    /// the exact destructive `Canvas` filter, so an adjustment
    /// layer at full opacity/Normal over one layer flattens to
    /// the destructive result. An inconsistent canvas (pixel
    /// buffer not matching its declared size, e.g. hand-built
    /// hostile input) is left untouched rather than indexed.
    /// True when the sanitized adjustment is the identity
    /// transform, so compositing it can skip the clone and
    /// filter entirely (a visible identity adjustment layer
    /// used to clone and re-filter the whole composite on
    /// every flatten).
    fn is_identity(self) -> bool {
        self.is_valid()
            && matches!(
                self.sanitized(),
                Adjustment::Saturation { scale: 1.0 }
                    | Adjustment::HueShift { degrees: 0.0 }
                    | Adjustment::Gamma { gamma: 1.0 }
                    | Adjustment::Levels {
                        black: 0.0,
                        white: 1.0
                    }
                    | Adjustment::BrightnessContrast {
                        brightness: 0.0,
                        contrast: 1.0
                    }
                    | Adjustment::Posterize { levels: 255 }
                    | Adjustment::Vignette { strength: 0.0, .. }
            )
    }

    pub fn apply_to_canvas(self, canvas: &mut Canvas) {
        let expected = (canvas.width as u64).checked_mul(canvas.height as u64);
        if expected != Some(canvas.pixels.len() as u64) || !self.is_valid() || self.is_identity() {
            return;
        }
        match self {
            Adjustment::Blur => canvas.blur(),
            Adjustment::Sharpen => canvas.sharpen(),
            Adjustment::Emboss => canvas.emboss(),
            Adjustment::EdgeDetect => canvas.edge_detect(),
            Adjustment::Pixelate { block } => canvas.pixelate(block),
            Adjustment::AutoLevels { clip_fraction } => {
                // Flat/empty/full-range: None, canvas unchanged.
                let _ = canvas.auto_levels(clip_fraction);
            }
            Adjustment::GaussianBlur { sigma } => canvas.gaussian_blur(sigma),
            Adjustment::Median { radius } => canvas.median_filter(radius),
            Adjustment::Vignette { strength, feather } => canvas.vignette(strength, feather),
            per_pixel => {
                for px in &mut canvas.pixels {
                    *px = per_pixel.apply_pixel(*px);
                }
            }
        }
    }

    /// Composite this adjustment over `dst` (the composite
    /// beneath) in place, gated per pixel by the adjustment
    /// layer's opacity x mask (mask sampled by coordinates,
    /// so a mask narrower than the composite still gates the
    /// right rows; outside the layer's bounds is unmasked).
    ///
    /// The interpolation is premultiplied: output alpha is
    /// the gate-lerp of backdrop and adjusted alpha, and
    /// colour is the gate-lerp of premultiplied colours, so
    /// a partial gate over a neighbourhood adjustment that
    /// spreads alpha (blur) yields half-strength colour
    /// rather than darkened grey, and inverting
    /// transparency stays canonical transparent black. For
    /// non-Normal modes the adjusted colour is first blended
    /// with the backdrop colour by the mode; that blend is
    /// faded in by backdrop share of the adjusted coverage,
    /// so over transparency
    /// the adjusted colour shows as-is instead of blending
    /// against meaningless stored RGB. An adjustment is a
    /// transform of what is beneath, not new paint: per-
    /// pixel kinds therefore preserve backdrop alpha exactly
    /// at every gate and mode (treating the adjusted pixel
    /// as a layer pixel used to inflate alpha 128 -> 192
    /// under Multiply).
    fn composite_over(self, dst: &mut Canvas, layer: &Layer) {
        if !self.is_valid() || !(0.0..=1.0).contains(&layer.opacity) {
            return;
        }
        let opacity = layer.opacity;
        if opacity <= 0.0 {
            return;
        }
        if layer.blend == BlendMode::Normal && self.is_identity() {
            return;
        }
        if layer.has_mask()
            && layer
                .mask
                .as_ref()
                .is_some_and(|m| m.iter().all(|&v| v == 0))
        {
            return;
        }
        let mut adjusted = dst.clone();
        self.apply_to_canvas(&mut adjusted);
        let mask = if layer.has_mask() {
            layer.mask.as_deref()
        } else {
            None
        };
        let (lw, lh) = (layer.canvas.width, layer.canvas.height);
        let width = dst.width.max(1);
        for (i, (d, a)) in dst
            .pixels
            .iter_mut()
            .zip(adjusted.pixels.iter())
            .enumerate()
        {
            let (x, y) = ((i as u32) % width, (i as u32) / width);
            let gate = match mask {
                Some(m) if x < lw && y < lh => {
                    opacity * m.get((y * lw + x) as usize).copied().unwrap_or(255) as f32 / 255.0
                }
                _ => opacity,
            };
            if gate <= 0.0 {
                continue;
            }
            let (dst_px, adj_px) = (*d, *a);
            let a_b = (dst_px >> 24) as f32 / 255.0;
            let a_adj = (adj_px >> 24) as f32 / 255.0;
            let out_alpha = (1.0 - gate) * a_b + gate * a_adj;
            if out_alpha <= 0.0 {
                *d = 0;
                continue;
            }
            let mut out = ((out_alpha * 255.0).round() as u32) << 24;
            for shift in [16u32, 8, 0] {
                let dst_c = ((dst_px >> shift) & 0xff) as f32;
                let adj_c = ((adj_px >> shift) & 0xff) as f32;
                let blended = layer.blend.channel(dst_c as u32, adj_c as u32) as f32;
                // Fade the mode blend in by how much of the
                // adjusted coverage the backdrop accounts for:
                // per-pixel kinds (a_adj == a_b) blend fully,
                // alpha spread into transparency (a_b == 0)
                // shows the adjusted colour as-is.
                let coverage = if a_adj > 0.0 {
                    (a_b / a_adj).min(1.0)
                } else {
                    0.0
                };
                let target = adj_c + (blended - adj_c) * coverage;
                let premul = (1.0 - gate) * a_b * dst_c + gate * a_adj * target;
                let chan = (premul / out_alpha).round().clamp(0.0, 255.0) as u32;
                out |= chan << shift;
            }
            *d = out;
        }
    }
}

/// One retained, re-editable text object on a layer.
///
/// `(x, y)` is the top-left of the text box in canvas coordinates
/// and `(width, height)` its measured bounds (the hit box). The
/// `raster` is the glyph coverage rendered from the model fields
/// by `text_tool`, cropped to its ink bounding box and placed at
/// `(raster_origin_x, raster_origin_y)`; it is a cache, not the
/// source of truth — editing any model field re-renders it. The
/// cache is persisted in the project format so a project still
/// displays/exports identically on a machine without the font;
/// re-editing there re-renders in the resolved (fallback) face.
#[derive(Clone, Debug, PartialEq)]
pub struct TextObject {
    /// Unique within the document (assigned by
    /// [`Document::add_text_object`]; 0 = unassigned).
    pub id: u64,
    pub x: f32,
    pub y: f32,
    pub text: String,
    /// Em size in canvas pixels.
    pub size: f32,
    /// Synthetic bold (offset second strike), as in chrome text.
    pub bold: bool,
    /// ARGB fill colour.
    pub color: u32,
    /// Font family; empty means the suite UI font.
    pub family: String,
    /// Measured bounds in canvas pixels.
    pub width: f32,
    pub height: f32,
    pub raster_origin_x: i32,
    pub raster_origin_y: i32,
    /// Cropped glyph raster (transparent elsewhere).
    pub raster: Canvas,
}

impl TextObject {
    /// Hit test against the measured bounds, expanded by `pad`
    /// canvas pixels on each side.
    pub fn contains(&self, x: f32, y: f32, pad: f32) -> bool {
        // Forged bounds / invalid pad refuse instead of
        // defaulting to a 1x1 box at the origin (proof22).
        if ![x, y, self.x, self.y, pad, self.width, self.height]
            .iter()
            .all(|v| v.is_finite())
            || pad < 0.0
            || self.width <= 0.0
            || self.height <= 0.0
        {
            return false;
        }
        let (w, h) = (self.width, self.height);
        x >= self.x - pad && y >= self.y - pad && x < self.x + w + pad && y < self.y + h + pad
    }
    pub fn is_blank(&self) -> bool {
        self.text.trim().is_empty()
    }
    /// Composite the cached raster over `canvas` (source-over,
    /// clipped). Returns pixels touched.
    pub fn composite_over(&self, canvas: &mut Canvas) -> usize {
        // Iterate only the raster/canvas intersection (a huge
        // or far-off-canvas raster costs nothing), in i64 so a
        // hostile origin cannot overflow, and tolerate a
        // raster/canvas whose pixel buffer does not match its
        // declared size instead of panicking on the index.
        let (ox, oy) = (self.raster_origin_x as i64, self.raster_origin_y as i64);
        // Bound iteration by the buffers that actually
        // exist, not just declared dims: forged
        // u32::MAX x u32::MAX dims over empty buffers
        // otherwise iterate ~1e19 empty cells.
        let eff_rows = |c: &Canvas| -> i64 {
            if c.width == 0 {
                0
            } else {
                (c.pixels.len() as i64 + c.width as i64 - 1) / c.width as i64
            }
        };
        let rx0 = (-ox).max(0);
        let ry0 = (-oy).max(0);
        let rx1 = (canvas.width as i64 - ox).min(self.raster.width as i64);
        let ry1 = (canvas.height as i64 - oy)
            .min(self.raster.height as i64)
            .min(eff_rows(&self.raster))
            .min(eff_rows(canvas) - oy);
        let mut touched = 0;
        for ry in ry0..ry1 {
            for rx in rx0..rx1 {
                let Some(&px) = ry
                    .checked_mul(self.raster.width as i64)
                    .and_then(|i| i.checked_add(rx))
                    .and_then(|i| usize::try_from(i).ok())
                    .and_then(|i| self.raster.pixels.get(i))
                else {
                    continue;
                };
                if (px >> 24) == 0 {
                    continue;
                }
                // Checked: forged canvas dims (u32::MAX x
                // u32::MAX) overflowed this i64 product.
                let Some(idx) = (oy + ry)
                    .checked_mul(canvas.width as i64)
                    .and_then(|i| i.checked_add(ox + rx))
                    .and_then(|i| usize::try_from(i).ok())
                else {
                    continue;
                };
                if let Some(dst) = canvas.pixels.get_mut(idx) {
                    *dst = blend_over(*dst, px);
                    touched += 1;
                }
            }
        }
        touched
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Layer {
    pub name: String,
    pub canvas: Canvas,
    pub visible: bool,
    /// 0.0..=1.0
    pub opacity: f32,
    pub blend: BlendMode,
    /// Optional grayscale mask, one byte per canvas pixel
    /// (255 = fully shown, 0 = fully hidden). `None` = no mask.
    /// A mask whose length no longer matches the canvas (should not
    /// happen through Document transforms) is ignored, not panicked on.
    pub mask: Option<Vec<u8>>,
    /// Retained editable text objects, bottom-to-top within the
    /// layer (composited over `canvas` at flatten time).
    pub text_objects: Vec<TextObject>,
    /// `Some` makes this an adjustment layer: `canvas` and
    /// `text_objects` stay empty and flatten transforms the
    /// composite beneath by this adjustment, gated by
    /// visibility/opacity/mask/blend mode.
    pub adjustment: Option<Adjustment>,
}

impl Layer {
    pub fn new(name: impl Into<String>, canvas: Canvas) -> Self {
        Self {
            name: name.into(),
            canvas,
            visible: true,
            opacity: 1.0,
            blend: BlendMode::Normal,
            mask: None,
            text_objects: Vec::new(),
            adjustment: None,
        }
    }
    /// An adjustment layer over a `width` x `height` document.
    /// Its canvas is a transparent placeholder of document size
    /// so mask/resize/crop/flip machinery works unchanged.
    pub fn adjustment_layer(width: u32, height: u32, adjustment: Adjustment) -> Self {
        let mut layer = Self::new(
            format!("{} adjustment", adjustment.label()),
            Canvas::new(width, height, 0x0000_0000),
        );
        // Stored as given: sanitising here would hide an
        // invalid adjustment from flatten's refusal.
        layer.adjustment = Some(adjustment);
        layer
    }
    pub fn is_adjustment(&self) -> bool {
        self.adjustment.is_some()
    }
    pub fn has_mask(&self) -> bool {
        // The mask must match the declared geometry as well as
        // the pixel buffer, or flip/rotate indexing into it by
        // width/height could run off the end.
        self.canvas.width > 0
            && self.canvas.height > 0
            && self.canvas.width as u64 * self.canvas.height as u64
                == self.canvas.pixels.len() as u64
            && self
                .mask
                .as_ref()
                .is_some_and(|m| m.len() == self.canvas.pixels.len())
    }
    /// Add (or reset) a mask filled with `value` (255 = reveal all,
    /// 0 = hide all, the two mainstream starting points).
    pub fn add_mask(&mut self, value: u8) {
        self.mask = Some(vec![value; self.canvas.pixels.len()]);
    }
    pub fn remove_mask(&mut self) -> bool {
        self.mask.take().is_some()
    }
    /// Invert the mask in place. False when there is no usable mask.
    pub fn invert_mask(&mut self) -> bool {
        if !self.has_mask() {
            return false;
        }
        if let Some(m) = &mut self.mask {
            for v in m.iter_mut() {
                *v = 255 - *v;
            }
        }
        true
    }
    /// Mask value at a pixel; 255 when unmasked or out of bounds.
    pub fn mask_at(&self, x: u32, y: u32) -> u8 {
        if !self.has_mask() || x >= self.canvas.width || y >= self.canvas.height {
            return 255;
        }
        self.mask.as_ref().unwrap()[(y * self.canvas.width + x) as usize]
    }
    /// Paint into the mask with a soft round brush toward `value`
    /// (255 reveals, 0 hides); `strength` 0..=1 scales each stamp.
    /// Creates a reveal-all mask first if none exists, so painting a
    /// mask never silently does nothing. Returns pixels touched.
    pub fn paint_mask_stamp(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        value: u8,
        strength: f32,
    ) -> usize {
        // Non-finite geometry/strength is refused without
        // mutating (a NaN centre used to stamp mask pixel
        // (0,0) to 0; an infinite radius looped over the whole
        // i32 range). The loop is clipped to the canvas first,
        // so an enormous finite radius costs canvas-size work.
        if ![cx, cy, radius, strength].iter().all(|v| v.is_finite())
            || radius < 0.5
            || !(0.0..=1.0).contains(&strength)
            || strength == 0.0
        {
            return 0;
        }
        let (w, h) = (self.canvas.width as i64, self.canvas.height as i64);
        // A buffer that disagrees with the declared size
        // would make the fresh mask shorter than the stamp
        // indices below.
        if w == 0 || h == 0 || !self.canvas.buffer_matches() {
            return 0;
        }
        let r = radius as f64;
        let (cx, cy) = (cx as f64, cy as f64);
        let x0 = ((cx - r - 1.0).floor() as i64).max(0);
        let x1 = ((cx + r + 1.0).ceil() as i64).min(w - 1);
        let y0 = ((cy - r - 1.0).floor() as i64).max(0);
        let y1 = ((cy + r + 1.0).ceil() as i64).min(h - 1);
        if x0 > x1 || y0 > y1 {
            return 0;
        }
        if !self.has_mask() {
            self.add_mask(255);
        }
        let strength = strength as f64;
        let mut touched = 0;
        let mask = self.mask.as_mut().unwrap();
        for y in y0..=y1 {
            for x in x0..=x1 {
                let dx = x as f64 + 0.5 - cx;
                let dy = y as f64 + 0.5 - cy;
                let dist = (dx * dx + dy * dy).sqrt();
                if dist > r {
                    continue;
                }
                let feather = 1.0 - (dist / r).powi(2);
                let t = (strength * feather).clamp(0.0, 1.0);
                let i = (y * w + x) as usize;
                let cur = mask[i] as f64;
                mask[i] = (cur + (value as f64 - cur) * t).round() as u8;
                touched += 1;
            }
        }
        touched
    }
    /// The layer's pixels with its text objects composited over
    /// them (optionally excluding one object, e.g. the one being
    /// re-edited in the GUI so its old glyphs do not show under
    /// the edit preview). Fast path clones only when needed.
    pub fn combined_canvas(&self, exclude: Option<u64>) -> Canvas {
        let mut out = self.canvas.clone();
        for obj in &self.text_objects {
            if Some(obj.id) != exclude {
                obj.composite_over(&mut out);
            }
        }
        out
    }
    /// Bake every text object into the layer pixels and drop the
    /// objects (merge-down / apply-mask: after this the text is
    /// pixels, honestly no longer editable). Returns how many
    /// objects were baked.
    pub fn bake_text_objects(&mut self) -> usize {
        let objects = std::mem::take(&mut self.text_objects);
        let n = objects.len();
        for obj in &objects {
            obj.composite_over(&mut self.canvas);
        }
        n
    }
    /// Transform the contents of `sel` on this layer as one
    /// unit: pixels, the layer mask, and every text object
    /// lying *fully* inside the (clipped) selection move
    /// together, so a masked / captioned region stays masked
    /// and captioned after flip/rotate/scale/nudge instead of
    /// the mask and text being left behind at the old place.
    ///
    /// Semantics mirror [`Canvas::transform_region`]: the
    /// original rectangle is cleared (pixels to `clear`, mask
    /// to 255 = reveal, so the cleared background shows) and
    /// the transformed fragment replaces its new bounding
    /// box. Returns `None` without mutating anything when the
    /// canvas transform is refused (result would leave the
    /// canvas, bad scale, selection misses).
    ///
    /// Text objects keep readable upright glyphs on
    /// flip/rotate (repositioned only, as document flip/rotate
    /// do); scale rescales position, bounds, em size and the
    /// glyph raster together. Objects only partly inside the
    /// selection are left untouched rather than split.
    pub fn transform_selection(
        &mut self,
        sel: Selection,
        transform: SelectionTransform,
        clear: u32,
    ) -> Option<Selection> {
        if self.is_adjustment() {
            // Nothing to lift: the layer is an effect, not
            // pixels. Its mask can be painted instead.
            return None;
        }
        // Multiples of 90 degrees take the exact paths in
        // pixels, mask and text alike.
        let transform = transform.canonical();
        let clipped = sel.clipped(self.canvas.width, self.canvas.height)?;
        // Lift the mask fragment before mutating anything.
        let mask_frag = if self.has_mask() {
            let mask = self.mask.as_ref().unwrap();
            let w = self.canvas.width as usize;
            let mut frag = Vec::with_capacity((clipped.width * clipped.height) as usize);
            for y in 0..clipped.height as usize {
                let row = (clipped.y as usize + y) * w + clipped.x as usize;
                frag.extend_from_slice(&mask[row..row + clipped.width as usize]);
            }
            Some(frag)
        } else {
            None
        };
        // Canvas first: it refuses without mutating, which
        // keeps the whole layer atomic.
        let dest = self.canvas.transform_region(sel, transform, clear)?;
        if let Some(frag) = mask_frag {
            let (frag, coverage, fw, fh) = transform_mask_fragment(
                frag,
                clipped.width,
                clipped.height,
                transform,
                dest.width,
                dest.height,
            );
            debug_assert_eq!((fw, fh), (dest.width, dest.height));
            let w = self.canvas.width as usize;
            let mask = self.mask.as_mut().unwrap();
            for y in 0..clipped.height as usize {
                let row = (clipped.y as usize + y) * w + clipped.x as usize;
                mask[row..row + clipped.width as usize].fill(255);
            }
            // Coverage is 1 everywhere except free-angle
            // rotation, whose uncovered corners keep the
            // existing mask (mirroring the pixel composite)
            // and whose edges blend by coverage.
            for y in 0..dest.height as usize {
                for x in 0..dest.width as usize {
                    let i = (dest.y as usize + y) * w + dest.x as usize + x;
                    let src = y * dest.width as usize + x;
                    let cov = coverage[src];
                    mask[i] = (frag[src] as f32 * cov + mask[i] as f32 * (1.0 - cov))
                        .round()
                        .clamp(0.0, 255.0) as u8;
                }
            }
        }
        for obj in &mut self.text_objects {
            let inside = obj.x >= clipped.x as f32
                && obj.y >= clipped.y as f32
                && obj.x + obj.width <= (clipped.x + clipped.width as i32) as f32
                && obj.y + obj.height <= (clipped.y + clipped.height as i32) as f32;
            if !inside {
                continue;
            }
            let (rx, ry) = (obj.x - clipped.x as f32, obj.y - clipped.y as f32);
            let (orx, ory) = (
                obj.raster_origin_x.saturating_sub(clipped.x),
                obj.raster_origin_y.saturating_sub(clipped.y),
            );
            let (sw, sh) = (clipped.width as f32, clipped.height as f32);
            let (rw, rh) = (obj.raster.width as i32, obj.raster.height as i32);
            match transform {
                SelectionTransform::Move(dx, dy) => {
                    obj.x += dx as f32;
                    obj.y += dy as f32;
                    obj.raster_origin_x = obj.raster_origin_x.saturating_add(dx);
                    obj.raster_origin_y = obj.raster_origin_y.saturating_add(dy);
                }
                SelectionTransform::FlipHorizontal => {
                    obj.x = clipped.x as f32 + (sw - rx - obj.width);
                    obj.raster_origin_x = clipped.x.saturating_add(
                        (clipped.width as i32)
                            .saturating_sub(orx)
                            .saturating_sub(rw),
                    );
                }
                SelectionTransform::FlipVertical => {
                    obj.y = clipped.y as f32 + (sh - ry - obj.height);
                    obj.raster_origin_y = clipped.y.saturating_add(
                        (clipped.height as i32)
                            .saturating_sub(ory)
                            .saturating_sub(rh),
                    );
                }
                SelectionTransform::Rotate90Cw => {
                    obj.x = dest.x as f32 + (sh - ry - obj.height);
                    obj.y = dest.y as f32 + rx;
                    obj.raster_origin_x = dest.x.saturating_add(
                        (clipped.height as i32)
                            .saturating_sub(ory)
                            .saturating_sub(rh),
                    );
                    obj.raster_origin_y = dest.y.saturating_add(orx);
                }
                SelectionTransform::Rotate90Ccw => {
                    obj.x = dest.x as f32 + ry;
                    obj.y = dest.y as f32 + (sw - rx - obj.width);
                    obj.raster_origin_x = dest.x.saturating_add(ory);
                    obj.raster_origin_y = dest.y.saturating_add(
                        (clipped.width as i32)
                            .saturating_sub(orx)
                            .saturating_sub(rw),
                    );
                }
                SelectionTransform::Rotate(degrees) => {
                    // The object's centre orbits the selection
                    // centre by the same angle the pixels
                    // turned; glyphs stay upright, as with
                    // flip/rotate-90. The dest-centre offset
                    // keeps text aligned with the rotated
                    // fragment when its bounding box parity
                    // shifts the centre by half a pixel.
                    let rad = degrees.rem_euclid(360.0).to_radians();
                    let (sin, cos) = rad.sin_cos();
                    let sc = (
                        clipped.x as f32 + (sw - 1.0) / 2.0,
                        clipped.y as f32 + (sh - 1.0) / 2.0,
                    );
                    let dc = (
                        dest.x as f32 + (dest.width as f32 - 1.0) / 2.0,
                        dest.y as f32 + (dest.height as f32 - 1.0) / 2.0,
                    );
                    let orbit = |px: f32, py: f32| {
                        let (ox, oy) = (px - sc.0, py - sc.1);
                        (dc.0 + ox * cos - oy * sin, dc.1 + ox * sin + oy * cos)
                    };
                    let (cx, cy) = orbit(obj.x + obj.width / 2.0, obj.y + obj.height / 2.0);
                    obj.x = cx - obj.width / 2.0;
                    obj.y = cy - obj.height / 2.0;
                    let (rcx, rcy) = orbit(
                        obj.raster_origin_x as f32 + (rw as f32 - 1.0) / 2.0,
                        obj.raster_origin_y as f32 + (rh as f32 - 1.0) / 2.0,
                    );
                    obj.raster_origin_x = (rcx - (rw as f32 - 1.0) / 2.0).round() as i32;
                    obj.raster_origin_y = (rcy - (rh as f32 - 1.0) / 2.0).round() as i32;
                }
                SelectionTransform::Scale(f) => {
                    obj.x = dest.x as f32 + rx * f;
                    obj.y = dest.y as f32 + ry * f;
                    obj.width *= f;
                    obj.height *= f;
                    obj.size *= f;
                    let nw = ((rw as f32 * f).round() as u32).max(1);
                    let nh = ((rh as f32 * f).round() as u32).max(1);
                    obj.raster = obj.raster.scaled(nw, nh);
                    obj.raster_origin_x = dest.x + (orx as f32 * f).round() as i32;
                    obj.raster_origin_y = dest.y + (ory as f32 * f).round() as i32;
                }
                SelectionTransform::SkewHorizontal(degrees)
                | SelectionTransform::SkewVertical(degrees) => {
                    // The object's centre shears with the
                    // pixels; glyphs stay upright, as with
                    // flip/rotate (the raster is not sheared,
                    // honestly — re-edit re-renders upright).
                    let horizontal = matches!(transform, SelectionTransform::SkewHorizontal(_));
                    let t = degrees.to_radians().tan();
                    let sc = (
                        clipped.x as f32 + (sw - 1.0) / 2.0,
                        clipped.y as f32 + (sh - 1.0) / 2.0,
                    );
                    let dc = (
                        dest.x as f32 + (dest.width as f32 - 1.0) / 2.0,
                        dest.y as f32 + (dest.height as f32 - 1.0) / 2.0,
                    );
                    let shear = |px: f32, py: f32| {
                        let (ox, oy) = (px - sc.0, py - sc.1);
                        if horizontal {
                            (dc.0 + ox + t * oy, dc.1 + oy)
                        } else {
                            (dc.0 + ox, dc.1 + oy + t * ox)
                        }
                    };
                    let (cx, cy) = shear(obj.x + obj.width / 2.0, obj.y + obj.height / 2.0);
                    obj.x = cx - obj.width / 2.0;
                    obj.y = cy - obj.height / 2.0;
                    let (rcx, rcy) = shear(
                        obj.raster_origin_x as f32 + (rw as f32 - 1.0) / 2.0,
                        obj.raster_origin_y as f32 + (rh as f32 - 1.0) / 2.0,
                    );
                    obj.raster_origin_x = (rcx - (rw as f32 - 1.0) / 2.0).round() as i32;
                    obj.raster_origin_y = (rcy - (rh as f32 - 1.0) / 2.0).round() as i32;
                }
                SelectionTransform::ScaleTo(_) => {
                    // Non-uniform drag-handle scale: position
                    // and bounds scale per axis; the em size
                    // follows the vertical factor (height is
                    // what defines it), so glyphs distort
                    // under a non-uniform drag until re-edit
                    // re-renders them, honestly.
                    let fx = dest.width as f32 / sw;
                    let fy = dest.height as f32 / sh;
                    obj.x = dest.x as f32 + rx * fx;
                    obj.y = dest.y as f32 + ry * fy;
                    obj.width *= fx;
                    obj.height *= fy;
                    obj.size *= fy;
                    let nw = ((rw as f32 * fx).round() as u32).max(1);
                    let nh = ((rh as f32 * fy).round() as u32).max(1);
                    obj.raster = obj.raster.scaled(nw, nh);
                    obj.raster_origin_x = dest.x + (orx as f32 * fx).round() as i32;
                    obj.raster_origin_y = dest.y + (ory as f32 * fy).round() as i32;
                }
            }
        }
        Some(dest)
    }

    /// Effective opacity at canvas coordinates (mask sampled
    /// by position; outside the layer is unmasked).
    fn effective_opacity_at(&self, x: u32, y: u32) -> f32 {
        self.opacity * self.mask_at(x, y) as f32 / 255.0
    }

    /// Effective opacity of one pixel: layer opacity x mask.
    fn effective_opacity(&self, index: usize) -> f32 {
        let opacity = self.opacity;
        if self.has_mask() {
            // An index past this layer's mask (an adjustment
            // layer smaller than the composite beneath it)
            // counts as unmasked, matching `mask_at`.
            let m = self
                .mask
                .as_ref()
                .unwrap()
                .get(index)
                .copied()
                .unwrap_or(255);
            opacity * m as f32 / 255.0
        } else {
            opacity
        }
    }
}

/// Apply a selection transform to a lifted grayscale mask
/// fragment, returning values plus per-pixel coverage (1
/// everywhere except free-angle rotation, whose uncovered
/// corners report 0 so the caller keeps the existing mask
/// there). Flips/rotations/moves are exact; scale is
/// bilinear to the destination size (mask values are plain
/// coverage, no premultiplication needed).
fn transform_mask_fragment(
    frag: Vec<u8>,
    w: u32,
    h: u32,
    transform: SelectionTransform,
    dest_w: u32,
    dest_h: u32,
) -> (Vec<u8>, Vec<f32>, u32, u32) {
    let at = |x: u32, y: u32| frag[(y * w + x) as usize];
    let full = |n: usize| vec![1.0f32; n];
    match transform {
        SelectionTransform::Move(..) => {
            let cov = full(frag.len());
            (frag, cov, w, h)
        }
        SelectionTransform::FlipHorizontal => {
            let out: Vec<u8> = (0..h)
                .flat_map(|y| (0..w).rev().map(move |x| at(x, y)))
                .collect();
            let cov = full(out.len());
            (out, cov, w, h)
        }
        SelectionTransform::FlipVertical => {
            let out: Vec<u8> = (0..h)
                .rev()
                .flat_map(|y| (0..w).map(move |x| at(x, y)))
                .collect();
            let cov = full(out.len());
            (out, cov, w, h)
        }
        // CW: (x, y) -> (h-1-y, x) in an h-wide fragment.
        SelectionTransform::Rotate90Cw => {
            let mut out = vec![255u8; frag.len()];
            for y in 0..h {
                for x in 0..w {
                    out[(x * h + (h - 1 - y)) as usize] = at(x, y);
                }
            }
            let cov = full(out.len());
            (out, cov, h, w)
        }
        // CCW: (x, y) -> (y, w-1-x) in an h-wide fragment.
        SelectionTransform::Rotate90Ccw => {
            let mut out = vec![255u8; frag.len()];
            for y in 0..h {
                for x in 0..w {
                    out[((w - 1 - x) * h + y) as usize] = at(x, y);
                }
            }
            let cov = full(out.len());
            (out, cov, h, w)
        }
        SelectionTransform::Rotate(degrees) => {
            if degrees == 180.0 {
                // Exact both-flips, mirroring the pixel path.
                let out: Vec<u8> = (0..h)
                    .rev()
                    .flat_map(|y| (0..w).rev().map(move |x| at(x, y)))
                    .collect();
                let cov = full(out.len());
                return (out, cov, w, h);
            }
            // Reuse the pixel resampler so mask and pixels
            // share one rotation geometry: pack the mask as
            // opaque grayscale, rotate, and read the value
            // back from a colour channel with the resampled
            // alpha as coverage.
            let packed = Canvas::from_pixels(
                w,
                h,
                frag.iter()
                    .map(|&v| 0xff00_0000 | (v as u32) << 16 | (v as u32) << 8 | v as u32)
                    .collect(),
            )
            .expect("mask fragment is w*h");
            let rotated = packed.rotated(degrees);
            debug_assert_eq!((rotated.width, rotated.height), (dest_w, dest_h));
            let values = rotated
                .pixels
                .iter()
                .map(|px| ((px >> 16) & 0xff) as u8)
                .collect();
            let coverage = rotated
                .pixels
                .iter()
                .map(|px| ((px >> 24) & 0xff) as f32 / 255.0)
                .collect();
            (values, coverage, rotated.width, rotated.height)
        }
        SelectionTransform::SkewHorizontal(degrees) | SelectionTransform::SkewVertical(degrees) => {
            // Same packed-grayscale reuse as Rotate, so mask
            // and pixels share one shear geometry; resampled
            // alpha is the coverage.
            let packed = Canvas::from_pixels(
                w,
                h,
                frag.iter()
                    .map(|&v| 0xff00_0000 | (v as u32) << 16 | (v as u32) << 8 | v as u32)
                    .collect(),
            )
            .expect("mask fragment is w*h");
            let skewed = packed.skewed(
                matches!(transform, SelectionTransform::SkewHorizontal(_)),
                degrees,
            );
            debug_assert_eq!((skewed.width, skewed.height), (dest_w, dest_h));
            let values = skewed
                .pixels
                .iter()
                .map(|px| ((px >> 16) & 0xff) as u8)
                .collect();
            let coverage = skewed
                .pixels
                .iter()
                .map(|px| ((px >> 24) & 0xff) as f32 / 255.0)
                .collect();
            (values, coverage, skewed.width, skewed.height)
        }
        SelectionTransform::Scale(_) | SelectionTransform::ScaleTo(_) => {
            let mut out = vec![255u8; (dest_w * dest_h) as usize];
            for dy in 0..dest_h {
                let sy =
                    ((dy as f32 + 0.5) * h as f32 / dest_h as f32 - 0.5).clamp(0.0, (h - 1) as f32);
                let y0 = sy.floor() as u32;
                let y1 = (y0 + 1).min(h - 1);
                let fy = sy - y0 as f32;
                for dx in 0..dest_w {
                    let sx = ((dx as f32 + 0.5) * w as f32 / dest_w as f32 - 0.5)
                        .clamp(0.0, (w - 1) as f32);
                    let x0 = sx.floor() as u32;
                    let x1 = (x0 + 1).min(w - 1);
                    let fx = sx - x0 as f32;
                    let v = at(x0, y0) as f32 * (1.0 - fx) * (1.0 - fy)
                        + at(x1, y0) as f32 * fx * (1.0 - fy)
                        + at(x0, y1) as f32 * (1.0 - fx) * fy
                        + at(x1, y1) as f32 * fx * fy;
                    out[(dy * dest_w + dx) as usize] = v.round().clamp(0.0, 255.0) as u8;
                }
            }
            let cov = full(out.len());
            (out, cov, dest_w, dest_h)
        }
    }
}

/// Axis-aligned rectangular selection in canvas coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl Selection {
    /// Normalise a drag between two corners (inclusive).
    pub fn from_corners(ax: i32, ay: i32, bx: i32, by: i32) -> Self {
        // i64 throughout: corners at opposite i32 extremes
        // overflowed the width subtraction (panic in debug,
        // a wrapped tiny selection in release).
        let x = ax.min(bx);
        let y = ay.min(by);
        Self {
            x,
            y,
            width: (ax.max(bx) as i64 - x as i64 + 1).clamp(1, u32::MAX as i64) as u32,
            height: (ay.max(by) as i64 - y as i64 + 1).clamp(1, u32::MAX as i64) as u32,
        }
    }
    pub fn contains(&self, x: i32, y: i32) -> bool {
        let (x, y) = (x as i64, y as i64);
        x >= self.x as i64
            && y >= self.y as i64
            && x < self.x as i64 + self.width as i64
            && y < self.y as i64 + self.height as i64
    }
    /// Intersection with a `w` x `h` canvas, if any.
    pub fn clipped(&self, w: u32, h: u32) -> Option<Selection> {
        let x0 = (self.x as i64).max(0);
        let y0 = (self.y as i64).max(0);
        let x1 = (self.x as i64 + self.width as i64).min(w as i64);
        let y1 = (self.y as i64 + self.height as i64).min(h as i64);
        if x1 <= x0 || y1 <= y0 {
            None
        } else {
            Some(Selection {
                x: x0 as i32,
                y: y0 as i32,
                width: (x1 - x0) as u32,
                height: (y1 - y0) as u32,
            })
        }
    }
    pub fn area(&self) -> u64 {
        self.width as u64 * self.height as u64
    }
}

/// One of the eight drag handles on a selection outline:
/// four corners and four edge midpoints. Pure geometry, so
/// the GUI drag and the tests share exactly one definition
/// of where a handle sits and what dragging it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionHandle {
    NorthWest,
    North,
    NorthEast,
    East,
    SouthEast,
    South,
    SouthWest,
    West,
}

impl SelectionHandle {
    /// All eight handles, corners first (hit-test priority
    /// order: on a small selection a corner must win over a
    /// nearby edge midpoint).
    pub const ALL: [SelectionHandle; 8] = [
        SelectionHandle::NorthWest,
        SelectionHandle::NorthEast,
        SelectionHandle::SouthEast,
        SelectionHandle::SouthWest,
        SelectionHandle::North,
        SelectionHandle::East,
        SelectionHandle::South,
        SelectionHandle::West,
    ];

    fn is_corner(self) -> bool {
        matches!(
            self,
            SelectionHandle::NorthWest
                | SelectionHandle::NorthEast
                | SelectionHandle::SouthEast
                | SelectionHandle::SouthWest
        )
    }

    /// Handle centre in canvas coordinates (inclusive pixel
    /// coordinates, matching [`Selection::from_corners`]).
    pub fn position(self, sel: Selection) -> (i32, i32) {
        // i64 edges clamped back to i32: a selection hugging
        // i32::MAX with a huge width overflowed `x + width`.
        let clamp_i32 = |v: i64| v.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        let left = sel.x;
        let right = clamp_i32(sel.x as i64 + sel.width.max(1) as i64 - 1);
        let top = sel.y;
        let bottom = clamp_i32(sel.y as i64 + sel.height.max(1) as i64 - 1);
        let mid_x = clamp_i32(left as i64 + (right as i64 - left as i64) / 2);
        let mid_y = clamp_i32(top as i64 + (bottom as i64 - top as i64) / 2);
        match self {
            SelectionHandle::NorthWest => (left, top),
            SelectionHandle::North => (mid_x, top),
            SelectionHandle::NorthEast => (right, top),
            SelectionHandle::East => (right, mid_y),
            SelectionHandle::SouthEast => (right, bottom),
            SelectionHandle::South => (mid_x, bottom),
            SelectionHandle::SouthWest => (left, bottom),
            SelectionHandle::West => (left, mid_y),
        }
    }

    /// The handle within `tol` canvas pixels (Chebyshev
    /// distance) of `(x, y)`, if any. Corners win over edge
    /// midpoints when both are in range.
    pub fn hit_test(sel: Selection, x: i32, y: i32, tol: i32) -> Option<Self> {
        if tol < 0 {
            return None;
        }
        Self::ALL.into_iter().find(|handle| {
            let (hx, hy) = handle.position(sel);
            (x as i64 - hx as i64).abs() <= tol as i64 && (y as i64 - hy as i64).abs() <= tol as i64
        })
    }

    /// The selection rectangle that dragging this handle to
    /// canvas pixel `(px, py)` would produce.
    ///
    /// The opposite corner/edge stays anchored; edge handles
    /// move one edge only. The moving edge clamps so the
    /// result is at least 1x1 and never flips past its
    /// anchor, and the whole rectangle stays inside a
    /// `canvas_w` x `canvas_h` canvas (the preview therefore
    /// always shows a committable rectangle; the transform's
    /// refuse-don't-clip rule remains the backstop).
    /// `keep_aspect` (Shift in the GUI) applies to corner
    /// handles only: the axis with the larger relative
    /// change drives a uniform scale about the anchor.
    pub fn drag_target(
        self,
        sel: Selection,
        px: i32,
        py: i32,
        canvas_w: u32,
        canvas_h: u32,
        keep_aspect: bool,
    ) -> Selection {
        // i64 edges: a hostile selection origin/size overflowed
        // the i32 edge arithmetic before any clamping ran.
        let canvas_w = canvas_w.max(1) as i64;
        let canvas_h = canvas_h.max(1) as i64;
        let px = (px as i64).clamp(0, canvas_w - 1);
        let py = (py as i64).clamp(0, canvas_h - 1);
        // Edges as [left, right) x [top, bottom).
        let (mut left, mut top) = (sel.x as i64, sel.y as i64);
        let (mut right, mut bottom) = (
            sel.x as i64 + sel.width.max(1) as i64,
            sel.y as i64 + sel.height.max(1) as i64,
        );
        let moves_left = matches!(
            self,
            SelectionHandle::NorthWest | SelectionHandle::West | SelectionHandle::SouthWest
        );
        let moves_right = matches!(
            self,
            SelectionHandle::NorthEast | SelectionHandle::East | SelectionHandle::SouthEast
        );
        let moves_top = matches!(
            self,
            SelectionHandle::NorthWest | SelectionHandle::North | SelectionHandle::NorthEast
        );
        let moves_bottom = matches!(
            self,
            SelectionHandle::SouthWest | SelectionHandle::South | SelectionHandle::SouthEast
        );
        if moves_left {
            left = px.min(right - 1);
        }
        if moves_right {
            right = (px + 1).max(left + 1);
        }
        if moves_top {
            top = py.min(bottom - 1);
        }
        if moves_bottom {
            bottom = (py + 1).max(top + 1);
        }
        if keep_aspect && self.is_corner() {
            let (sw, sh) = (sel.width.max(1) as f32, sel.height.max(1) as f32);
            let scale_x = (right - left) as f32 / sw;
            let scale_y = (bottom - top) as f32 / sh;
            // Dominant axis: the larger relative change.
            let mut factor = if (scale_x - 1.0).abs() >= (scale_y - 1.0).abs() {
                scale_x
            } else {
                scale_y
            };
            // Room from the anchor corner to the canvas edge
            // in the drag direction caps the uniform scale.
            let avail_w = if moves_left {
                sel.x as i64 + sel.width.max(1) as i64
            } else {
                canvas_w - sel.x as i64
            };
            let avail_h = if moves_top {
                sel.y as i64 + sel.height.max(1) as i64
            } else {
                canvas_h - sel.y as i64
            };
            factor = factor
                .min(avail_w.max(1) as f32 / sw)
                .min(avail_h.max(1) as f32 / sh);
            let new_w = ((sw * factor).round() as i64).max(1);
            let new_h = ((sh * factor).round() as i64).max(1);
            if moves_left {
                left = right - new_w;
            } else {
                right = left + new_w;
            }
            if moves_top {
                top = bottom - new_h;
            } else {
                bottom = top + new_h;
            }
        }
        // Final clamp inside the canvas (covers a selection
        // that started partly off-canvas); size is preserved
        // where it fits at all.
        let width = (right - left).clamp(1, canvas_w);
        let height = (bottom - top).clamp(1, canvas_h);
        Selection {
            x: left.clamp(0, canvas_w - width) as i32,
            y: top.clamp(0, canvas_h - height) as i32,
            width: width as u32,
            height: height as u32,
        }
    }
}

pub const MAX_LAYERS: usize = 24;

/// Total layer-pixel budget shared by every growth path
/// (resize, resize_canvas, add/duplicate layer), matching
/// the project format's save cap: a document that cannot
/// be saved must not be buildable into an OOM either
/// (proof round 7 — `resize`/`add_layer` used to bypass
/// the budget `resize_canvas` enforced).
pub const MAX_TOTAL_LAYER_PIXELS: u64 = 256_000_000;

/// Retained text objects per layer, matching the project
/// format's decode cap so a document built through the model
/// always round-trips through save/reopen.
pub const MAX_TEXT_OBJECTS_PER_LAYER: usize = 512;

/// Undo/redo snapshots kept per stack, on top of the byte
/// cap: without it a tiny document's snapshots are so small
/// the byte cap alone would retain millions of entries.
pub const MAX_HISTORY_ENTRIES: usize = 256;

/// Layer-name byte cap, matching the project format; a
/// duplicated layer's name is truncated to fit with its
/// " copy" suffix instead of growing on every duplicate.
const MAX_LAYER_NAME_BYTES: usize = 256;

/// Strip control and bidi/format characters, trim, and cap
/// at 256 bytes on a char boundary. Shared by layer rename
/// and project decode so a name means the same thing however
/// it arrived.
pub fn sanitize_layer_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_control() || is_invisible_name_char(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_LAYER_NAME_BYTES {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

#[derive(Clone, Debug, PartialEq)]
pub struct Document {
    pub width: u32,
    pub height: u32,
    /// Bottom layer first.
    pub layers: Vec<Layer>,
    pub active: usize,
    /// Next text-object id to assign (monotonic; ids are never
    /// reused within a document, so a stale selection cannot
    /// silently point at a different object).
    pub next_text_id: u64,
}

/// Model-level sanity for a retained text object, mirroring
/// the project decoder and the text entry caps: finite
/// geometry, bounded text/family, and a glyph raster whose
/// buffer matches its declared size within canvas limits.
/// Selection scaling may push `size`/bounds past the editor
/// range, so those are only required finite and positive.
fn valid_text_object(obj: &TextObject) -> bool {
    [obj.x, obj.y, obj.width, obj.height, obj.size]
        .iter()
        .all(|v| v.is_finite())
        && obj.width >= 0.0
        && obj.height >= 0.0
        && obj.size > 0.0
        && obj.text.chars().count() <= 512
        && obj.family.len() <= 256
        && (1..=8192).contains(&obj.raster.width)
        && (1..=8192).contains(&obj.raster.height)
        && obj.raster.width as u64 * obj.raster.height as u64 == obj.raster.pixels.len() as u64
}

impl Document {
    pub fn from_canvas(canvas: Canvas, layer_name: &str) -> Self {
        Self {
            width: canvas.width,
            height: canvas.height,
            layers: vec![Layer::new(layer_name, canvas)],
            active: 0,
            next_text_id: 1,
        }
    }

    pub fn new(width: u32, height: u32, background: u32) -> Self {
        Self::from_canvas(Canvas::new(width, height, background), "Background")
    }

    /// Clamp a stale/hostile `active` index back into range
    /// (the fields are pub, so callers and decoders can leave
    /// it past the end). False when there are no layers.
    fn normalize_active(&mut self) -> bool {
        if self.layers.is_empty() {
            self.active = 0;
            return false;
        }
        self.active = self.active.min(self.layers.len() - 1);
        true
    }

    /// Would `layers` layers at the document size stay
    /// within the total-pixel budget?
    fn within_pixel_budget(&self, layers: usize, width: u32, height: u32) -> bool {
        width as u64 * height as u64 * layers.max(1) as u64 <= MAX_TOTAL_LAYER_PIXELS
    }

    pub fn active_layer(&self) -> &Layer {
        // An empty layer list is only reachable through
        // the pub fields; `layers.len() - 1` underflowed
        // and panicked. Return a shared empty layer
        // instead (the &mut accessor materialises a real
        // one). Callers that must distinguish check
        // `layers.is_empty()` first.
        static EMPTY: std::sync::OnceLock<Layer> = std::sync::OnceLock::new();
        if self.layers.is_empty() {
            return EMPTY.get_or_init(|| Layer::new("", Canvas::new(1, 1, 0)));
        }
        &self.layers[self.active.min(self.layers.len() - 1)]
    }
    pub fn active_layer_mut(&mut self) -> &mut Layer {
        if self.layers.is_empty() {
            // Materialise the background layer, as
            // add_layer does for an empty document.
            self.layers.push(Layer::new(
                "Background",
                Canvas::new(self.width, self.height, 0),
            ));
            self.active = 0;
        }
        let i = self.active.min(self.layers.len() - 1);
        &mut self.layers[i]
    }
    pub fn active_canvas(&self) -> &Canvas {
        &self.active_layer().canvas
    }
    pub fn active_canvas_mut(&mut self) -> &mut Canvas {
        &mut self.active_layer_mut().canvas
    }

    /// Add a transparent layer above the active one and select it.
    /// Returns false at the layer cap.
    pub fn add_layer(&mut self) -> bool {
        if self.layers.len() >= MAX_LAYERS
            || !self.within_pixel_budget(self.layers.len() + 1, self.width, self.height)
        {
            return false;
        }
        let n = self.layers.len() + 1;
        let layer = Layer::new(
            format!("Layer {n}"),
            Canvas::new(self.width, self.height, 0x0000_0000),
        );
        if !self.normalize_active() {
            // Empty document (only reachable through the pub
            // fields): the new layer becomes the document.
            self.layers.push(layer);
            self.active = 0;
            return true;
        }
        self.active += 1;
        self.layers.insert(self.active, layer);
        true
    }

    /// Add an adjustment layer above the active one and select
    /// it. It transforms everything beneath it at flatten time
    /// and can be hidden, masked, reordered or deleted without
    /// touching the layers below. False at the layer cap.
    pub fn add_adjustment_layer(&mut self, adjustment: Adjustment) -> bool {
        if !adjustment.is_valid()
            || self.layers.len() >= MAX_LAYERS
            || !self.within_pixel_budget(self.layers.len() + 1, self.width, self.height)
        {
            return false;
        }
        let layer = Layer::adjustment_layer(self.width, self.height, adjustment);
        if !self.normalize_active() {
            self.layers.push(layer);
            self.active = 0;
            return true;
        }
        self.active += 1;
        self.layers.insert(self.active, layer);
        true
    }

    /// Retune the active layer's adjustment in place (the GUI
    /// reuses the Adjust buttons on an adjustment layer).
    /// False when the active layer is not an adjustment layer.
    /// The layer is renamed only while it still carries the
    /// default "<kind> adjustment" name, so a user-renamed
    /// layer (project files can carry any name) keeps its name.
    pub fn set_active_adjustment(&mut self, adjustment: Adjustment) -> bool {
        if !adjustment.is_valid() || !self.normalize_active() {
            return false;
        }
        let layer = self.active_layer_mut();
        let Some(old) = layer.adjustment else {
            return false;
        };
        if layer.name == format!("{} adjustment", old.label()) {
            layer.name = format!("{} adjustment", adjustment.label());
        }
        layer.adjustment = Some(adjustment);
        true
    }

    pub fn duplicate_active(&mut self) -> bool {
        if self.layers.len() >= MAX_LAYERS
            || !self.within_pixel_budget(self.layers.len() + 1, self.width, self.height)
            || !self.normalize_active()
        {
            return false;
        }
        let mut copy = self.active_layer().clone();
        // Copied text objects get fresh ids: ids are unique
        // document-wide, so selecting/editing one copy can never
        // address the other. Allocation is all-or-nothing: on
        // id exhaustion nothing is inserted or renumbered.
        let Some(ids) = self.allocate_text_ids(copy.text_objects.len()) else {
            return false;
        };
        for (obj, id) in copy.text_objects.iter_mut().zip(ids) {
            obj.id = id;
        }
        let mut name = copy.name.clone();
        while name.len() + " copy".len() > MAX_LAYER_NAME_BYTES {
            name.pop();
        }
        copy.name = format!("{name} copy");
        self.active += 1;
        self.layers.insert(self.active, copy);
        true
    }

    /// Allocate `count` fresh document-unique text ids,
    /// advancing `next_text_id` past them. Skips ids already in
    /// use (a stale `next_text_id` must not reissue a live id)
    /// and refuses, mutating nothing, when the id space is
    /// exhausted instead of wrapping or overflowing.
    fn allocate_text_ids(&mut self, count: usize) -> Option<Vec<u64>> {
        let mut used: Vec<u64> = self
            .layers
            .iter()
            .flat_map(|l| l.text_objects.iter().map(|o| o.id))
            .collect();
        let mut candidate = self.next_text_id.max(1);
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            while used.contains(&candidate) {
                candidate = candidate.checked_add(1)?;
            }
            // The last assignable id is u64::MAX - 2: the
            // counter left behind (id + 1) must stay savable
            // (project encode/decode refuse a counter of
            // u64::MAX and ids >= u64::MAX - 1). Assigning
            // MAX - 1 succeeded into a document that could
            // never save or reopen.
            if candidate >= u64::MAX - 1 {
                return None;
            }
            ids.push(candidate);
            used.push(candidate);
            // Reserve one past the last id too, so the next
            // allocation never starts on u64::MAX and wraps.
            candidate = candidate.checked_add(1)?;
        }
        if count > 0 {
            self.next_text_id = candidate;
        }
        Some(ids)
    }

    /// Delete the active layer. The last remaining layer is kept.
    pub fn delete_active(&mut self) -> bool {
        if self.layers.len() <= 1 || !self.normalize_active() {
            return false;
        }
        self.layers.remove(self.active);
        if self.active >= self.layers.len() {
            self.active = self.layers.len() - 1;
        }
        true
    }

    pub fn move_active_up(&mut self) -> bool {
        if !self.normalize_active() || self.active + 1 >= self.layers.len() {
            return false;
        }
        self.layers.swap(self.active, self.active + 1);
        self.active += 1;
        true
    }

    pub fn move_active_down(&mut self) -> bool {
        if !self.normalize_active() || self.active == 0 {
            return false;
        }
        self.layers.swap(self.active, self.active - 1);
        self.active -= 1;
        true
    }

    /// Merge the active layer into the one below it (respecting
    /// visibility/opacity/blend), removing the active layer.
    /// Text objects on both layers are baked into pixels: the
    /// merged result is a plain raster layer (the top layer's
    /// text must end up under nothing it was not under before,
    /// and the below layer's text must not resurface on top of
    /// the merged pixels). An invisible top layer merges
    /// nothing, so the below layer's text stays editable.
    /// Why merge-down would not be flatten-equivalent, if
    /// it would not: the merged layer keeps the below
    /// layer's visibility/opacity/blend/mask, so merging
    /// into a hidden, translucent, blended or masked layer
    /// (or baking an adjustment into anything but the
    /// bottom layer, since flatten applies it to the whole
    /// composite beneath) would change the image. Refusing
    /// is honest; the user can unhide/reset/apply first.
    pub fn merge_down_refusal(&self) -> Option<&'static str> {
        if self.active == 0 || self.active >= self.layers.len() {
            return Some("Nothing below to merge into.");
        }
        let top = &self.layers[self.active];
        let below = &self.layers[self.active - 1];
        if !top.canvas.buffer_matches() || !below.canvas.buffer_matches() {
            return Some("Cannot merge layers whose pixels do not match their size.");
        }
        if below.is_adjustment() {
            return Some(
                "Cannot merge into an adjustment layer. Merge the adjustment down, or delete/reorder it first.",
            );
        }
        if !top.visible {
            return None; // removing a hidden layer is exact
        }
        if !(0.0..=1.0).contains(&top.opacity) || top.adjustment.is_some_and(|a| !a.is_valid()) {
            return Some("Cannot merge a layer with invalid opacity or adjustment parameters.");
        }
        if !below.visible {
            return Some(
                "Cannot merge into a hidden layer: the result would disappear. Show it first.",
            );
        }
        if below.opacity != 1.0 {
            return Some("Cannot merge into a translucent layer: set its opacity to 100% first.");
        }
        if below.blend != BlendMode::Normal {
            return Some("Cannot merge into a blended layer: set its blend mode to Normal first.");
        }
        if below.has_mask() {
            return Some("Cannot merge into a masked layer: apply or remove its mask first.");
        }
        if top.is_adjustment() && self.active - 1 != 0 {
            return Some(
                "An adjustment layer can only merge into the bottom layer; it affects everything beneath it.",
            );
        }
        None
    }

    pub fn merge_down(&mut self) -> bool {
        if !self.normalize_active() || self.active == 0 {
            return false;
        }
        // Mismatched layer sizes would zip-truncate and then
        // delete the top layer: refuse without mutating.
        let (top, below) = (&self.layers[self.active], &self.layers[self.active - 1]);
        if (top.canvas.width, top.canvas.height) != (below.canvas.width, below.canvas.height) {
            return false;
        }
        // An adjustment cannot be merged into, and merging a
        // pixel layer into one would silently drop the effect:
        // refuse both (delete/reorder the adjustment instead).
        // Merging an adjustment *down* into a pixel layer is
        // the bake path below.
        if self.layers[self.active - 1].is_adjustment() {
            return false;
        }
        if self.merge_down_refusal().is_some() {
            return false;
        }
        let top = self.layers.remove(self.active);
        self.active -= 1;
        if top.visible {
            if let Some(adjustment) = top.adjustment {
                // Bake the effect into the layer below, gated
                // by the adjustment layer's opacity/mask. The
                // below layer's text is baked first so it is
                // adjusted too, exactly as flatten showed it.
                let below = &mut self.layers[self.active];
                below.bake_text_objects();
                // Take the canvas out so the gate closure can
                // borrow `top` while we mutate the pixels.
                let mut canvas =
                    std::mem::replace(&mut below.canvas, Canvas::new(0, 0, 0x0000_0000));
                adjustment.composite_over(&mut canvas, &top);
                below.canvas = canvas;
                return true;
            }
            let top_pixels = top.combined_canvas(None);
            let below = &mut self.layers[self.active];
            below.bake_text_objects();
            for (i, (dst, src)) in below
                .canvas
                .pixels
                .iter_mut()
                .zip(top_pixels.pixels.iter())
                .enumerate()
            {
                *dst = blend_layer_pixel(*dst, *src, top.effective_opacity(i), top.blend);
            }
        }
        true
    }

    /// Bake the active layer's mask into its alpha and drop the
    /// mask (mainstream "Apply Layer Mask"). False without a mask.
    pub fn apply_active_mask(&mut self) -> bool {
        if !self.normalize_active() {
            return false;
        }
        let layer = self.active_layer_mut();
        if layer.is_adjustment() {
            // The mask gates the effect itself; there is no
            // alpha to bake it into. It stays live (paintable,
            // invertible, removable).
            return false;
        }
        if !layer.has_mask() {
            return false;
        }
        // The mask gated the text objects too; bake them first
        // so applying the mask scales their alpha with the rest
        // of the layer instead of unmasking them.
        layer.bake_text_objects();
        let mask = layer.mask.take().unwrap();
        for (px, m) in layer.canvas.pixels.iter_mut().zip(mask.iter()) {
            let a = (((*px >> 24) & 0xff) * *m as u32 + 127) / 255;
            *px = if a == 0 {
                0
            } else {
                (*px & 0x00ff_ffff) | (a << 24)
            };
        }
        true
    }

    /// Composite all visible layers (pixels + retained text
    /// objects) into one canvas. This is the export image.
    pub fn flatten(&self) -> Canvas {
        self.flatten_excluding(None)
    }

    /// Like [`Document::flatten`], but one text object
    /// `(layer index, id)` is left out — the GUI uses this while
    /// that object is being re-edited, so the edit preview is
    /// the only copy on screen and deleting characters really
    /// removes glyphs. Export always uses plain `flatten`.
    pub fn flatten_excluding(&self, exclude: Option<(usize, u64)>) -> Canvas {
        // A visible layer with invalid opacity/adjustment
        // refuses the whole export (empty canvas, proof21)
        // instead of flattening a clamped/sanitised image
        // reported as the document. Hidden layers do not
        // block it; invalid document dimensions already read
        // as the empty canvas via `Canvas::new`.
        if self.layers.iter().any(|layer| {
            layer.visible
                && (!(0.0..=1.0).contains(&layer.opacity)
                    || layer.adjustment.is_some_and(|a| !a.is_valid()))
        }) {
            return Canvas::new(0, 0, 0);
        }
        let mut out = Canvas::new(self.width, self.height, 0x0000_0000);
        for (li, layer) in self.layers.iter().enumerate() {
            if !layer.visible {
                continue;
            }
            if let Some(adjustment) = layer.adjustment {
                // Transform the composite beneath, blended back
                // by the layer's blend mode and gated by
                // opacity x mask, so a masked/half-opacity
                // adjustment is a partial effect.
                adjustment.composite_over(&mut out, layer);
                continue;
            }
            let combined;
            let pixels: &[u32] = if layer.text_objects.is_empty() {
                &layer.canvas.pixels
            } else {
                let ex = exclude.filter(|(l, _)| *l == li).map(|(_, id)| id);
                combined = layer.combined_canvas(ex);
                // SAFETY of lifetimes: `combined` outlives the loop below.
                &combined.pixels
            };
            // Composite by coordinates over the intersection:
            // a layer whose size disagrees with the document
            // (hand-built hostile input) must land in its own
            // rows, not smear across the output through a
            // flat zip, and its mask gates by position.
            let copy_w = out.width.min(layer.canvas.width);
            let copy_h = out.height.min(layer.canvas.height);
            for y in 0..copy_h {
                for x in 0..copy_w {
                    let Some(&src) =
                        pixels.get((y as u64 * layer.canvas.width as u64 + x as u64) as usize)
                    else {
                        continue;
                    };
                    let dst = &mut out.pixels[(y * out.width + x) as usize];
                    *dst =
                        blend_layer_pixel(*dst, src, layer.effective_opacity_at(x, y), layer.blend);
                }
            }
        }
        out
    }

    /// Add a text object to a layer, assigning it a fresh
    /// document-unique id. Returns the id, or `None` for a bad
    /// layer index / blank text (blank objects are never kept).
    pub fn add_text_object_to(&mut self, layer: usize, mut obj: TextObject) -> Option<u64> {
        if layer >= self.layers.len()
            || obj.is_blank()
            || self.layers[layer].is_adjustment()
            || self.layers[layer].text_objects.len() >= MAX_TEXT_OBJECTS_PER_LAYER
            || !valid_text_object(&obj)
        {
            return None;
        }
        let id = self.allocate_text_ids(1)?.pop()?;
        obj.id = id;
        self.layers[layer].text_objects.push(obj);
        Some(id)
    }

    /// Add a text object to the active layer.
    pub fn add_text_object(&mut self, obj: TextObject) -> Option<u64> {
        if !self.normalize_active() {
            return None;
        }
        self.add_text_object_to(self.active, obj)
    }

    pub fn text_object(&self, layer: usize, id: u64) -> Option<&TextObject> {
        self.layers
            .get(layer)?
            .text_objects
            .iter()
            .find(|o| o.id == id)
    }

    /// Replace an object's model + raster in place (re-edit
    /// commit), keeping its id and stacking position.
    pub fn replace_text_object(&mut self, layer: usize, id: u64, mut obj: TextObject) -> bool {
        if obj.is_blank() || !valid_text_object(&obj) {
            return false;
        }
        let Some(slot) = self
            .layers
            .get_mut(layer)
            .and_then(|l| l.text_objects.iter_mut().find(|o| o.id == id))
        else {
            return false;
        };
        obj.id = id;
        *slot = obj;
        true
    }

    pub fn remove_text_object(&mut self, layer: usize, id: u64) -> Option<TextObject> {
        let objects = &mut self.layers.get_mut(layer)?.text_objects;
        let pos = objects.iter().position(|o| o.id == id)?;
        Some(objects.remove(pos))
    }

    /// Move an object to a new top-left; the cached raster
    /// follows by the same delta (no re-render needed).
    pub fn move_text_object(&mut self, layer: usize, id: u64, x: f32, y: f32) -> bool {
        let Some(obj) = self
            .layers
            .get_mut(layer)
            .and_then(|l| l.text_objects.iter_mut().find(|o| o.id == id))
        else {
            return false;
        };
        if !x.is_finite() || !y.is_finite() || !obj.x.is_finite() || !obj.y.is_finite() {
            return false;
        }
        // Refuse moves past the savable geometry (project
        // cap) instead of clamping to a different position
        // and reporting success (proof22).
        if !(-8192.0..=self.width as f32 + 8192.0).contains(&x)
            || !(-8192.0..=self.height as f32 + 8192.0).contains(&y)
        {
            return false;
        }
        obj.raster_origin_x = (x + (obj.raster_origin_x as f32 - obj.x)).round() as i32;
        obj.raster_origin_y = (y + (obj.raster_origin_y as f32 - obj.y)).round() as i32;
        obj.x = x;
        obj.y = y;
        true
    }

    /// Topmost text object at a canvas point: visible layers
    /// top-to-bottom, objects top-to-bottom within a layer.
    /// Returns `(layer index, id)`.
    pub fn find_text_at(&self, x: f32, y: f32) -> Option<(usize, u64)> {
        for (li, layer) in self.layers.iter().enumerate().rev() {
            if !layer.visible {
                continue;
            }
            for obj in layer.text_objects.iter().rev() {
                if obj.contains(x, y, 3.0) {
                    return Some((li, obj.id));
                }
            }
        }
        None
    }

    /// Total retained text objects across all layers.
    pub fn text_object_count(&self) -> usize {
        self.layers.iter().map(|l| l.text_objects.len()).sum()
    }

    /// Resize every layer (top-left anchored, like Canvas::resize).
    pub fn resize(&mut self, width: u32, height: u32, background: u32) {
        // Refuse sizes outside 1..=8192 unmutated, as
        // resize_canvas does, instead of clamping to a
        // different document size (proof22).
        if width == 0 || height == 0 || width > 8192 || height > 8192 {
            return;
        }
        // Same total-pixel budget resize_canvas enforces:
        // past it, resizing is a no-op rather than a
        // multi-gigabyte allocation (proof round 7).
        if !self.within_pixel_budget(self.layers.len(), width, height) {
            return;
        }
        for (i, layer) in self.layers.iter_mut().enumerate() {
            let fill = if i == 0 { background } else { 0 };
            if layer.has_mask() {
                let (ow, oh) = (layer.canvas.width, layer.canvas.height);
                let old = layer.mask.take().unwrap();
                let mut mask = vec![255u8; width as usize * height as usize];
                for y in 0..height.min(oh) {
                    for x in 0..width.min(ow) {
                        if let Some(&v) = old.get((y as u64 * ow as u64 + x as u64) as usize) {
                            mask[(y * width + x) as usize] = v;
                        }
                    }
                }
                layer.mask = Some(mask);
            }
            layer.canvas.resize(width, height, fill);
        }
        self.width = width;
        self.height = height;
    }

    pub fn flip_horizontal(&mut self) {
        let w = self.width as f32;
        for layer in &mut self.layers {
            for obj in &mut layer.text_objects {
                obj.x = w - obj.x - obj.width;
                obj.raster_origin_x = (self.width as i32)
                    .saturating_sub(obj.raster_origin_x)
                    .saturating_sub(obj.raster.width as i32);
            }
            layer.canvas.flip_horizontal();
            if layer.has_mask() {
                let w = layer.canvas.width as usize;
                for row in layer.mask.as_mut().unwrap().chunks_mut(w) {
                    row.reverse();
                }
            }
        }
    }
    pub fn flip_vertical(&mut self) {
        let h = self.height as f32;
        for layer in &mut self.layers {
            for obj in &mut layer.text_objects {
                obj.y = h - obj.y - obj.height;
                obj.raster_origin_y = (self.height as i32)
                    .saturating_sub(obj.raster_origin_y)
                    .saturating_sub(obj.raster.height as i32);
            }
            layer.canvas.flip_vertical();
            if layer.has_mask() {
                let w = layer.canvas.width as usize;
                let mask = layer.mask.as_mut().unwrap();
                let rows: Vec<&[u8]> = mask.chunks(w).collect();
                *mask = rows.iter().rev().flat_map(|r| r.iter().copied()).collect();
            }
        }
    }
    pub fn rotate_90_cw(&mut self) {
        let old_h = self.height;
        for layer in &mut self.layers {
            // Text objects move to the rotated position but keep
            // horizontal, readable glyphs (documented limit).
            for obj in &mut layer.text_objects {
                let (x, y) = (obj.x, obj.y);
                obj.x = old_h as f32 - y - obj.height;
                obj.y = x;
                let (ox, oy) = (obj.raster_origin_x, obj.raster_origin_y);
                obj.raster_origin_x = (old_h as i32)
                    .saturating_sub(oy)
                    .saturating_sub(obj.raster.height as i32);
                obj.raster_origin_y = ox;
            }
            if layer.has_mask() {
                let (w, h) = (layer.canvas.width, layer.canvas.height);
                let old = layer.mask.take().unwrap();
                let mut mask = vec![255u8; old.len()];
                for y in 0..h {
                    for x in 0..w {
                        // CW: (x, y) -> (h-1-y, x) in an h-wide image.
                        mask[(x * h + (h - 1 - y)) as usize] = old[(y * w + x) as usize];
                    }
                }
                layer.mask = Some(mask);
            }
            layer.canvas.rotate_90_cw();
        }
        std::mem::swap(&mut self.width, &mut self.height);
    }

    /// Crop every layer (pixels, masks and text-object
    /// positions) to `sel` clipped to the canvas. False when
    /// the selection does not intersect the canvas.
    pub fn crop(&mut self, sel: Selection) -> bool {
        let Some(clipped) = sel.clipped(self.width, self.height) else {
            return false;
        };
        for layer in &mut self.layers {
            if layer.has_mask() {
                let (ow, _) = (layer.canvas.width, layer.canvas.height);
                let old = layer.mask.take().unwrap();
                if clipped.width > 8192 || clipped.height > 8192 {
                    // Document size disagrees with every real
                    // canvas; drop the mask rather than allocate
                    // a hostile clipped area.
                    layer.mask = None;
                } else {
                    let mut mask = vec![255u8; clipped.width as usize * clipped.height as usize];
                    for y in 0..clipped.height {
                        for x in 0..clipped.width {
                            let src = ((y as i64 + clipped.y as i64) * ow as i64
                                + (x as i64 + clipped.x as i64))
                                as usize;
                            if let Some(&v) = old.get(src) {
                                mask[(y * clipped.width + x) as usize] = v;
                            }
                        }
                    }
                    layer.mask = Some(mask);
                }
            }
            layer.canvas.crop(clipped);
            for obj in &mut layer.text_objects {
                obj.x -= clipped.x as f32;
                obj.y -= clipped.y as f32;
                obj.raster_origin_x = obj.raster_origin_x.saturating_sub(clipped.x);
                obj.raster_origin_y = obj.raster_origin_y.saturating_sub(clipped.y);
            }
        }
        self.width = clipped.width;
        self.height = clipped.height;
        true
    }

    /// Resize the whole document canvas: every layer canvas
    /// and mask, text objects shifted by the anchor offset.
    /// `offset_x/y` place the old origin in the new canvas
    /// (0,0 = top-left anchored; (new-old)/2 = centred).
    /// Bottom layer grows with `background`, upper layers
    /// transparent; new mask area reveals (255). Refuses
    /// (without mutating) zero/oversized dimensions and a
    /// total layer-pixel count past the project budget, so a
    /// resize cannot OOM or create an unsavable document.
    pub fn resize_canvas(
        &mut self,
        width: u32,
        height: u32,
        offset_x: i32,
        offset_y: i32,
        background: u32,
    ) -> bool {
        if width == 0 || height == 0 || width > 8192 || height > 8192 {
            return false;
        }
        if !self.within_pixel_budget(self.layers.len(), width, height) {
            return false;
        }
        if width == self.width && height == self.height && offset_x == 0 && offset_y == 0 {
            return false;
        }
        for (i, layer) in self.layers.iter_mut().enumerate() {
            if layer.has_mask() {
                let (ow, oh) = (layer.canvas.width, layer.canvas.height);
                let old = layer.mask.take().unwrap();
                let mut mask = vec![255u8; width as usize * height as usize];
                for y in 0..oh as i32 {
                    let dy = y + offset_y;
                    if dy < 0 || dy >= height as i32 {
                        continue;
                    }
                    for x in 0..ow as i32 {
                        let dx = x + offset_x;
                        if dx < 0 || dx >= width as i32 {
                            continue;
                        }
                        if let Some(&v) = old.get((y as u32 * ow + x as u32) as usize) {
                            mask[(dy as u32 * width + dx as u32) as usize] = v;
                        }
                    }
                }
                layer.mask = Some(mask);
            }
            layer.canvas.resize_anchored(
                width,
                height,
                if i == 0 { background } else { 0 },
                offset_x,
                offset_y,
            );
            for obj in &mut layer.text_objects {
                obj.x += offset_x as f32;
                obj.y += offset_y as f32;
                obj.raster_origin_x = obj.raster_origin_x.saturating_add(offset_x);
                obj.raster_origin_y = obj.raster_origin_y.saturating_add(offset_y);
            }
        }
        self.width = width;
        self.height = height;
        true
    }

    /// Rename a layer. The name is sanitized the same way
    /// project decode sanitizes it (control/bidi-format
    /// characters stripped, trimmed, capped at 256 bytes);
    /// an empty result or bad index refuses without
    /// mutating. Returns true when the name changed.
    pub fn rename_layer(&mut self, index: usize, name: &str) -> bool {
        let Some(layer) = self.layers.get_mut(index) else {
            return false;
        };
        let clean = sanitize_layer_name(name);
        if clean.is_empty() || clean == layer.name {
            return false;
        }
        layer.name = clean;
        true
    }

    /// Approximate retained bytes, including per-layer and
    /// per-text-object overhead and names: counting pixels
    /// alone let a many-layer tiny document retain far more
    /// than the history cap suggests. Saturating throughout.
    fn byte_size(&self) -> usize {
        let mut total = 64usize;
        for l in &self.layers {
            total = total
                .saturating_add(128)
                .saturating_add(l.name.len())
                .saturating_add(l.canvas.pixels.len().saturating_mul(4))
                .saturating_add(l.mask.as_ref().map_or(0, |m| m.len()));
            for o in &l.text_objects {
                total = total
                    .saturating_add(128)
                    .saturating_add(o.text.len())
                    .saturating_add(o.family.len())
                    .saturating_add(o.raster.pixels.len().saturating_mul(4));
            }
        }
        total.max(1)
    }
}

/// Bounded undo/redo over whole-document snapshots. The byte
/// cap covers undo and redo combined and each stack is also
/// entry-capped ([`MAX_HISTORY_ENTRIES`]); oldest snapshots
/// drop first. One snapshot is always kept even if it alone
/// exceeds the byte cap, so undo never becomes impossible
/// merely because the document is large.
#[derive(Clone, Debug)]
pub struct DocHistory {
    undo: Vec<Document>,
    redo: Vec<Document>,
    pub cap_bytes: usize,
}

impl Default for DocHistory {
    fn default() -> Self {
        Self::new(96 * 1024 * 1024)
    }
}

impl DocHistory {
    pub fn new(cap_bytes: usize) -> Self {
        Self {
            undo: Vec::new(),
            redo: Vec::new(),
            cap_bytes,
        }
    }
    fn trim(&mut self) {
        while self.undo.len() > MAX_HISTORY_ENTRIES {
            self.undo.remove(0);
        }
        while self.redo.len() > MAX_HISTORY_ENTRIES {
            self.redo.remove(0);
        }
        // Combined byte cap: prefer dropping the oldest undo
        // snapshot (farthest past); only when undo is empty
        // drop the oldest redo entry (farthest future), so the
        // nearest step in either direction survives longest.
        loop {
            let total = self
                .undo
                .iter()
                .chain(self.redo.iter())
                .fold(0usize, |acc, d| acc.saturating_add(d.byte_size()));
            if total <= self.cap_bytes || self.undo.len() + self.redo.len() <= 1 {
                break;
            }
            if !self.undo.is_empty() {
                self.undo.remove(0);
            } else {
                self.redo.remove(0);
            }
        }
    }
    pub fn push(&mut self, current: &Document) {
        self.undo.push(current.clone());
        self.redo.clear();
        self.trim();
    }
    pub fn undo(&mut self, current: &mut Document) -> bool {
        match self.undo.pop() {
            Some(prev) => {
                self.redo.push(current.clone());
                *current = prev;
                self.trim();
                true
            }
            None => false,
        }
    }
    pub fn redo(&mut self, current: &mut Document) -> bool {
        match self.redo.pop() {
            Some(next) => {
                self.undo.push(current.clone());
                *current = next;
                self.trim();
                true
            }
            None => false,
        }
    }
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }
    pub fn undo_depth(&self) -> usize {
        self.undo.len()
    }
    pub fn redo_depth(&self) -> usize {
        self.redo.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: u32 = 0xffff_0000;
    const BLUE: u32 = 0xff00_00ff;
    const BLACK: u32 = 0xff00_0000;
    const WHITE: u32 = 0xffff_ffff;

    #[test]
    fn layers_composite_with_opacity_and_visibility() {
        let mut doc = Document::new(8, 8, WHITE);
        assert!(doc.add_layer());
        assert_eq!(doc.active, 1);
        doc.active_canvas_mut().clear(RED);
        assert_eq!(doc.flatten().get(4, 4), Some(RED));
        // Half opacity red over white is pinkish.
        doc.layers[1].opacity = 0.5;
        let px = doc.flatten().get(4, 4).unwrap();
        assert_eq!((px >> 16) & 0xff, 0xff);
        assert!(((px >> 8) & 0xff) > 0x60 && ((px >> 8) & 0xff) < 0xa0);
        // Hidden layer does not composite.
        doc.layers[1].visible = false;
        assert_eq!(doc.flatten().get(4, 4), Some(WHITE));
        // Transparent upper layer shows the page.
        doc.layers[1].visible = true;
        doc.layers[1].opacity = 1.0;
        doc.active_canvas_mut().clear(0);
        assert_eq!(doc.flatten().get(4, 4), Some(WHITE));
    }

    #[test]
    fn blend_modes_math() {
        // Multiply: white x red = red; red x blue = black.
        assert_eq!(blend_layer_pixel(WHITE, RED, 1.0, BlendMode::Multiply), RED);
        assert_eq!(
            blend_layer_pixel(RED, BLUE, 1.0, BlendMode::Multiply),
            0xff00_0000
        );
        // Screen: black screened with anything = that thing.
        assert_eq!(
            blend_layer_pixel(0xff00_0000, RED, 1.0, BlendMode::Screen),
            RED
        );
        // Overlay with mid grey is close to identity.
        let base = 0xff40_80c0;
        let out = blend_layer_pixel(base, 0xff80_8080, 1.0, BlendMode::Overlay);
        for shift in [16, 8, 0] {
            let d = ((out >> shift) & 0xff) as i32 - ((base >> shift) & 0xff) as i32;
            assert!(d.abs() <= 2, "overlay grey shifted channel {shift} by {d}");
        }
        assert_eq!(BlendMode::Normal.next(), BlendMode::Multiply);
    }

    #[test]
    fn layer_ops_and_merge() {
        let mut doc = Document::new(6, 6, WHITE);
        assert!(!doc.delete_active()); // last layer is kept
        assert!(!doc.merge_down());
        doc.add_layer();
        doc.active_canvas_mut().clear(BLUE);
        assert!(doc.duplicate_active());
        assert_eq!(doc.layers.len(), 3);
        assert!(doc.layers[2].name.contains("copy"));
        assert!(doc.move_active_down());
        assert_eq!(doc.active, 1);
        assert!(doc.move_active_up());
        assert!(doc.merge_down());
        assert_eq!(doc.layers.len(), 2);
        assert_eq!(doc.flatten().get(3, 3), Some(BLUE));
        assert!(doc.delete_active());
        assert_eq!(doc.layers.len(), 1);
        // Cap is enforced.
        for _ in 0..MAX_LAYERS + 5 {
            doc.add_layer();
        }
        assert_eq!(doc.layers.len(), MAX_LAYERS);
    }

    #[test]
    fn selection_geometry() {
        let s = Selection::from_corners(10, 8, 3, 20);
        assert_eq!((s.x, s.y, s.width, s.height), (3, 8, 8, 13));
        assert!(s.contains(3, 8) && s.contains(10, 20) && !s.contains(11, 20));
        let clipped = Selection::from_corners(-5, -5, 4, 4)
            .clipped(100, 100)
            .unwrap();
        assert_eq!((clipped.x, clipped.y, clipped.width), (0, 0, 5));
        assert!(Selection::from_corners(-9, -9, -2, -2)
            .clipped(10, 10)
            .is_none());
    }

    #[test]
    fn doc_history_undo_redo() {
        let mut doc = Document::new(4, 4, WHITE);
        let mut h = DocHistory::new(1024 * 1024);
        h.push(&doc);
        doc.add_layer();
        doc.active_canvas_mut().clear(RED);
        assert!(h.can_undo() && !h.can_redo());
        assert!(h.undo(&mut doc));
        assert_eq!(doc.layers.len(), 1);
        assert!(h.redo(&mut doc));
        assert_eq!(doc.flatten().get(2, 2), Some(RED));
    }

    #[test]
    fn transforms_apply_to_all_layers() {
        let mut doc = Document::new(4, 2, WHITE);
        doc.add_layer();
        doc.active_canvas_mut().set(0, 0, RED);
        doc.flip_horizontal();
        assert_eq!(doc.layers[1].canvas.get(3, 0), Some(RED));
        doc.rotate_90_cw();
        assert_eq!((doc.width, doc.height), (2, 4));
        assert_eq!(doc.layers[0].canvas.width, 2);
        doc.resize(8, 8, WHITE);
        assert_eq!(doc.layers[1].canvas.get(7, 7), Some(0)); // transparent fill
        assert_eq!(doc.layers[0].canvas.get(7, 7), Some(WHITE));
    }

    #[test]
    fn extended_blend_modes_pixel_math() {
        // Opaque src over opaque dst: result channel = mode formula.
        let dst = 0xff64_c832; // 100,200,50
        let src = 0xffc8_6496; // 200,100,150
        let ch = |px: u32, sh: u32| (px >> sh) & 0xff;
        let d = blend_layer_pixel(dst, src, 1.0, BlendMode::Darken);
        assert_eq!((ch(d, 16), ch(d, 8), ch(d, 0)), (100, 100, 50));
        let l = blend_layer_pixel(dst, src, 1.0, BlendMode::Lighten);
        assert_eq!((ch(l, 16), ch(l, 8), ch(l, 0)), (200, 200, 150));
        let df = blend_layer_pixel(dst, src, 1.0, BlendMode::Difference);
        assert_eq!((ch(df, 16), ch(df, 8), ch(df, 0)), (100, 100, 100));
        // Dodge with white src saturates; burn with black src blacks out.
        assert_eq!(
            blend_layer_pixel(dst, WHITE, 1.0, BlendMode::ColorDodge),
            WHITE
        );
        assert_eq!(
            blend_layer_pixel(dst, 0xff00_0000, 1.0, BlendMode::ColorBurn),
            0xff00_0000
        );
        // Hard light with mid-gray src is ~identity; soft light too.
        let gray = 0xff80_8080;
        for mode in [BlendMode::HardLight, BlendMode::SoftLight] {
            let out = blend_layer_pixel(dst, gray, 1.0, mode);
            for sh in [16, 8, 0] {
                assert!(ch(out, sh).abs_diff(ch(dst, sh)) <= 2, "{mode:?} {out:#x}");
            }
        }
        // Exclusion with black src is identity.
        assert_eq!(
            blend_layer_pixel(dst, 0xff00_0000, 1.0, BlendMode::Exclusion),
            dst
        );
        // Cycle visits every mode exactly once and returns to start.
        let mut m = BlendMode::Normal;
        for _ in 0..BlendMode::ALL.len() {
            m = m.next();
        }
        assert_eq!(m, BlendMode::Normal);
    }

    #[test]
    fn layer_mask_hides_reveals_and_bakes() {
        let mut doc = Document::new(4, 4, WHITE);
        doc.add_layer();
        doc.active_canvas_mut().clear(RED);
        doc.active_layer_mut().add_mask(0); // hide all
        assert_eq!(doc.flatten().get(1, 1), Some(WHITE));
        // Paint a reveal stamp in the middle.
        let touched = doc
            .active_layer_mut()
            .paint_mask_stamp(2.0, 2.0, 1.5, 255, 1.0);
        assert!(touched > 0);
        let flat = doc.flatten();
        assert_eq!(flat.get(0, 0), Some(WHITE)); // corner still hidden
        let mid = flat.get(2, 2).unwrap();
        assert!(
            (mid >> 16) & 0xff > 200 && (mid >> 8) & 0xff < 80,
            "{mid:#x}"
        );
        // Invert flips hidden/revealed.
        assert!(doc.active_layer_mut().invert_mask());
        assert_eq!(doc.flatten().get(0, 0), Some(RED));
        // Bake: mask becomes alpha, mask dropped, composite unchanged.
        let before = doc.flatten().pixels.clone();
        assert!(doc.apply_active_mask());
        assert!(!doc.active_layer().has_mask());
        assert_eq!(doc.flatten().pixels, before);
        assert!(!doc.apply_active_mask()); // nothing left to bake
    }

    #[test]
    fn mask_survives_transforms_and_merge() {
        let mut doc = Document::new(4, 2, WHITE);
        doc.add_layer();
        doc.active_canvas_mut().clear(RED);
        doc.active_layer_mut().add_mask(255);
        doc.active_layer_mut().mask.as_mut().unwrap()[0] = 0; // hide (0,0)
        doc.flip_horizontal();
        assert_eq!(doc.active_layer().mask_at(3, 0), 0);
        assert_eq!(doc.active_layer().mask_at(0, 0), 255);
        doc.rotate_90_cw();
        assert_eq!((doc.width, doc.height), (2, 4));
        assert!(doc.active_layer().has_mask());
        doc.resize(6, 6, WHITE);
        assert!(doc.active_layer().has_mask());
        assert_eq!(doc.active_layer().mask_at(5, 5), 255); // new area revealed
                                                           // Merge honours the mask: hidden pixel stays background.
        let mut doc2 = Document::new(2, 1, WHITE);
        doc2.add_layer();
        doc2.active_canvas_mut().clear(RED);
        doc2.active_layer_mut().add_mask(255);
        doc2.active_layer_mut().mask.as_mut().unwrap()[0] = 0;
        assert!(doc2.merge_down());
        assert_eq!(doc2.flatten().get(0, 0), Some(WHITE));
        assert_eq!(doc2.flatten().get(1, 0), Some(RED));
    }

    fn text_obj(x: f32, y: f32, w: f32, h: f32) -> TextObject {
        TextObject {
            id: 7,
            x,
            y,
            text: "Hi".into(),
            size: 20.0,
            bold: false,
            color: RED,
            family: String::new(),
            width: w,
            height: h,
            raster_origin_x: x as i32,
            raster_origin_y: y as i32,
            raster: Canvas::new(w as u32, h as u32, RED),
        }
    }

    #[test]
    fn selection_transform_moves_mask_and_text_with_pixels() {
        // 10x8 layer, selection 2,1 4x3; mask hides one corner
        // of the selection, text sits fully inside it.
        let mut layer = Layer::new("L", Canvas::new(10, 8, WHITE));
        layer.canvas.set(2, 1, RED);
        layer.add_mask(255);
        layer.mask.as_mut().unwrap()[1 * 10 + 2] = 0; // hidden at (2,1)
        layer.text_objects.push(text_obj(3.0, 2.0, 2.0, 1.0));
        let sel = Selection {
            x: 2,
            y: 1,
            width: 4,
            height: 3,
        };
        let dest = layer
            .transform_selection(sel, SelectionTransform::Move(3, 2), WHITE)
            .unwrap();
        assert_eq!(
            dest,
            Selection {
                x: 5,
                y: 3,
                width: 4,
                height: 3
            }
        );
        assert_eq!(layer.canvas.get(5, 3), Some(RED));
        assert_eq!(layer.canvas.get(2, 1), Some(WHITE));
        // Mask hole travelled; cleared origin reveals again.
        assert_eq!(layer.mask_at(5, 3), 0);
        assert_eq!(layer.mask_at(2, 1), 255);
        let obj = &layer.text_objects[0];
        assert_eq!((obj.x, obj.y), (6.0, 4.0));
        assert_eq!((obj.raster_origin_x, obj.raster_origin_y), (6, 4));
    }

    #[test]
    fn selection_flip_and_rotate_reposition_mask_and_text() {
        let mut layer = Layer::new("L", Canvas::new(10, 8, WHITE));
        layer.add_mask(255);
        layer.mask.as_mut().unwrap()[0] = 0; // (0,0)
        layer.text_objects.push(text_obj(0.0, 0.0, 2.0, 1.0));
        let sel = Selection {
            x: 0,
            y: 0,
            width: 4,
            height: 2,
        };
        layer
            .transform_selection(sel, SelectionTransform::FlipHorizontal, WHITE)
            .unwrap();
        assert_eq!(layer.mask_at(3, 0), 0);
        assert_eq!(layer.mask_at(0, 0), 255);
        assert_eq!(layer.text_objects[0].x, 2.0);
        // Rotate the 4x2 selection CW about its centre: dest
        // 2x4 centred on (2,1) -> (1,-1) leaves canvas, refused
        // atomically (mask/text/pixels unchanged).
        let before = layer.clone();
        assert_eq!(
            layer.transform_selection(sel, SelectionTransform::Rotate90Cw, WHITE),
            None
        );
        assert_eq!(layer, before);
        // A rotate that fits: selection 1,2 4x2 -> dest 2x4 at (2,1).
        let sel2 = Selection {
            x: 1,
            y: 2,
            width: 4,
            height: 2,
        };
        layer.mask.as_mut().unwrap()[2 * 10 + 1] = 0; // (1,2) top-left
        layer.text_objects[0] = text_obj(1.0, 2.0, 2.0, 1.0);
        let dest = layer
            .transform_selection(sel2, SelectionTransform::Rotate90Cw, WHITE)
            .unwrap();
        assert_eq!(
            dest,
            Selection {
                x: 2,
                y: 1,
                width: 2,
                height: 4
            }
        );
        // CW: top-left of fragment -> top-right of dest.
        assert_eq!(layer.mask_at(3, 1), 0);
        let obj = &layer.text_objects[0];
        assert_eq!((obj.x, obj.y), (3.0, 1.0));
    }

    #[test]
    fn selection_free_angle_rotate_carries_mask_and_text() {
        // 20x20 layer, 8x8 selection at (6,6) rotated 45
        // degrees: dest bbox 12x12 at (4,4).
        let mut layer = Layer::new("L", Canvas::new(20, 20, WHITE));
        layer.add_mask(255);
        // 2x2 mask hole at the selection's left-middle; a
        // single pixel would dilute under resampling.
        for y in 9..11 {
            for x in 6..8 {
                layer.mask.as_mut().unwrap()[y * 20 + x] = 0;
            }
        }
        layer.mask.as_mut().unwrap()[4 * 20 + 4] = 0; // outside sel, inside dest bbox corner
        layer.text_objects.push(text_obj(7.0, 7.0, 2.0, 1.0));
        // Partly outside the selection: must not move.
        layer.text_objects.push(text_obj(12.0, 7.0, 4.0, 1.0));
        let sel = Selection {
            x: 6,
            y: 6,
            width: 8,
            height: 8,
        };
        let dest = layer
            .transform_selection(sel, SelectionTransform::Rotate(45.0), WHITE)
            .unwrap();
        assert_eq!(
            dest,
            Selection {
                x: 4,
                y: 4,
                width: 12,
                height: 12
            }
        );
        // The mask hole orbited with the pixels to the
        // upper-left diagonal; the uncovered dest corner
        // kept its existing mask instead of being wiped.
        assert!(layer.mask_at(7, 7) < 128, "hole at {}", layer.mask_at(7, 7));
        assert_eq!(layer.mask_at(4, 4), 0, "uncovered corner mask kept");
        assert_eq!(layer.mask_at(6, 6), 255, "cleared origin reveals");
        // Text centre orbited CW about the selection centre,
        // glyphs upright (size unchanged).
        let obj = &layer.text_objects[0];
        assert!((obj.x - 8.85).abs() < 0.1, "obj.x {}", obj.x);
        assert!((obj.y - 6.53).abs() < 0.1, "obj.y {}", obj.y);
        assert_eq!((obj.width, obj.height), (2.0, 1.0));
        assert_eq!(layer.text_objects[1].x, 12.0, "partial text stays");

        // Rotate(90) through the layer is identical to
        // Rotate90Cw, mask and text included; a non-finite
        // angle is refused atomically.
        let mut a = Layer::new("L", Canvas::new(10, 8, WHITE));
        a.add_mask(255);
        a.mask.as_mut().unwrap()[2 * 10 + 1] = 0;
        a.text_objects.push(text_obj(1.0, 2.0, 2.0, 1.0));
        let mut b = a.clone();
        let sel2 = Selection {
            x: 1,
            y: 2,
            width: 4,
            height: 2,
        };
        assert_eq!(
            a.transform_selection(sel2, SelectionTransform::Rotate(90.0), WHITE),
            b.transform_selection(sel2, SelectionTransform::Rotate90Cw, WHITE)
        );
        assert_eq!(a, b, "Rotate(90) == Rotate90Cw at layer level");
        let before = a.clone();
        assert_eq!(
            a.transform_selection(sel2, SelectionTransform::Rotate(f32::NAN), WHITE),
            None
        );
        assert_eq!(a, before, "refused rotation mutates nothing");
    }

    #[test]
    fn selection_scale_rescales_mask_and_text_partials_stay() {
        let mut layer = Layer::new("L", Canvas::new(12, 12, WHITE));
        layer.add_mask(0); // hide all: scaled fragment stays 0
        layer.text_objects.push(text_obj(4.0, 4.0, 4.0, 2.0));
        // Partly outside the selection: must not move.
        layer.text_objects.push(text_obj(9.0, 4.0, 4.0, 2.0));
        let sel = Selection {
            x: 4,
            y: 4,
            width: 4,
            height: 4,
        };
        let dest = layer
            .transform_selection(sel, SelectionTransform::Scale(2.0), WHITE)
            .unwrap();
        assert_eq!(
            dest,
            Selection {
                x: 2,
                y: 2,
                width: 8,
                height: 8
            }
        );
        assert_eq!(layer.mask_at(2, 2), 0);
        assert_eq!(layer.mask_at(0, 0), 0); // outside dest untouched
        let obj = &layer.text_objects[0];
        assert_eq!(
            (obj.x, obj.y, obj.width, obj.height, obj.size),
            (2.0, 2.0, 8.0, 4.0, 40.0)
        );
        assert_eq!((obj.raster.width, obj.raster.height), (8, 4));
        assert_eq!(layer.text_objects[1].x, 9.0);
        // Refused scale mutates nothing.
        let before = layer.clone();
        assert_eq!(
            layer.transform_selection(dest, SelectionTransform::Scale(4.0), WHITE),
            None
        );
        assert_eq!(layer, before);
    }

    #[test]
    fn adjustment_pixel_math_matches_destructive_canvas_ops() {
        let pixels = vec![
            0xff10_243e,
            0x80f0_6423,
            0xff00_0000,
            0xffff_ffff,
            0x0000_0000,
            0xff2a_9d8f,
        ];
        let base = Canvas::from_pixels(3, 2, pixels).unwrap();
        let cases: [(Adjustment, fn(&mut Canvas)); 10] = [
            (Adjustment::Invert, |c| c.invert()),
            (Adjustment::Grayscale, |c| c.grayscale()),
            (Adjustment::Sepia, |c| c.sepia()),
            (
                Adjustment::BrightnessContrast {
                    brightness: 0.08,
                    contrast: 1.15,
                },
                |c| c.adjust_brightness_contrast(0.08, 1.15),
            ),
            (Adjustment::Saturation { scale: 1.25 }, |c| {
                c.adjust_saturation(1.25)
            }),
            (Adjustment::Saturation { scale: 0.0 }, |c| {
                c.adjust_saturation(0.0)
            }),
            (
                Adjustment::Levels {
                    black: 0.1,
                    white: 0.9,
                },
                |c| c.adjust_levels(0.1, 0.9),
            ),
            (Adjustment::Gamma { gamma: 1.8 }, |c| c.adjust_gamma(1.8)),
            (Adjustment::Posterize { levels: 4 }, |c| c.posterize(4)),
            (Adjustment::Threshold { level: 100 }, |c| c.threshold(100)),
        ];
        for (adjustment, destructive) in cases {
            let mut via_layer = base.clone();
            adjustment.apply_to_canvas(&mut via_layer);
            let mut via_canvas = base.clone();
            destructive(&mut via_canvas);
            assert_eq!(via_layer.pixels, via_canvas.pixels, "{adjustment:?}");
        }
        // Hue shift: red rotated 120 degrees is green, alpha kept,
        // grey is unchanged, full turn is identity (within HSV
        // round-trip rounding); NaN refuses (0, proof21).
        let green = Adjustment::HueShift { degrees: 120.0 }.apply_pixel(RED);
        assert_eq!(green, 0xff00_ff00);
        assert_eq!(
            Adjustment::HueShift { degrees: 90.0 }.apply_pixel(0x8080_8080),
            0x8080_8080
        );
        assert_eq!(
            Adjustment::HueShift { degrees: f32::NAN }.apply_pixel(0xff10_243e),
            0
        );
        assert_eq!(
            Adjustment::BrightnessContrast {
                brightness: f32::INFINITY,
                contrast: -5.0,
            }
            .sanitized(),
            Adjustment::BrightnessContrast {
                brightness: 0.0,
                contrast: 0.0,
            }
        );
    }

    #[test]
    fn handle_positions_cover_corners_and_edge_midpoints() {
        let sel = Selection {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        };
        assert_eq!(SelectionHandle::NorthWest.position(sel), (10, 20));
        assert_eq!(SelectionHandle::North.position(sel), (24, 20));
        assert_eq!(SelectionHandle::NorthEast.position(sel), (39, 20));
        assert_eq!(SelectionHandle::East.position(sel), (39, 39));
        assert_eq!(SelectionHandle::SouthEast.position(sel), (39, 59));
        assert_eq!(SelectionHandle::South.position(sel), (24, 59));
        assert_eq!(SelectionHandle::SouthWest.position(sel), (10, 59));
        assert_eq!(SelectionHandle::West.position(sel), (10, 39));
    }

    #[test]
    fn hit_test_prefers_corners_over_edges() {
        // Small selection: the North midpoint is within
        // tolerance of NorthWest too; the corner must win.
        let sel = Selection {
            x: 10,
            y: 10,
            width: 6,
            height: 6,
        };
        assert_eq!(
            SelectionHandle::hit_test(sel, 12, 10, 3),
            Some(SelectionHandle::NorthWest)
        );
        // Interior and out-of-tolerance points miss; the
        // tolerance boundary itself hits.
        assert_eq!(SelectionHandle::hit_test(sel, 13, 13, 1), None);
        assert_eq!(
            SelectionHandle::hit_test(sel, 7, 10, 3),
            Some(SelectionHandle::NorthWest)
        );
        assert_eq!(SelectionHandle::hit_test(sel, 6, 10, 3), None);
        assert_eq!(SelectionHandle::hit_test(sel, 10, 10, -1), None);
    }

    #[test]
    fn drag_southeast_anchors_northwest() {
        let sel = Selection {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        };
        assert_eq!(
            SelectionHandle::SouthEast.drag_target(sel, 59, 79, 200, 200, false),
            Selection {
                x: 10,
                y: 20,
                width: 50,
                height: 60
            }
        );
    }

    #[test]
    fn drag_northwest_anchors_southeast() {
        let sel = Selection {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        };
        assert_eq!(
            SelectionHandle::NorthWest.drag_target(sel, 0, 10, 200, 200, false),
            Selection {
                x: 0,
                y: 10,
                width: 40,
                height: 50
            }
        );
    }

    #[test]
    fn adjustment_layer_flattens_over_beneath_only() {
        let mut doc = Document::new(4, 4, RED);
        assert!(doc.add_adjustment_layer(Adjustment::Invert));
        assert_eq!(doc.active, 1);
        assert!(doc.active_layer().is_adjustment());
        assert_eq!(doc.active_layer().name, "Invert adjustment");
        // Red inverted is cyan; the layer below is untouched.
        assert_eq!(doc.flatten().get(2, 2), Some(0xff00_ffff));
        assert_eq!(doc.layers[0].canvas.get(2, 2), Some(RED));
        // Hidden adjustment = no effect; half opacity = halfway.
        doc.layers[1].visible = false;
        assert_eq!(doc.flatten().get(2, 2), Some(RED));
        doc.layers[1].visible = true;
        doc.layers[1].opacity = 0.5;
        assert_eq!(doc.flatten().get(2, 2), Some(0xff80_8080));
        doc.layers[1].opacity = 1.0;
        // A mask gates the effect per pixel.
        doc.layers[1].add_mask(0);
        assert_eq!(doc.flatten().get(2, 2), Some(RED));
        doc.layers[1].mask.as_mut().unwrap()[2 * 4 + 2] = 255;
        assert_eq!(doc.flatten().get(2, 2), Some(0xff00_ffff));
        assert_eq!(doc.flatten().get(0, 0), Some(RED));
        // Layers above the adjustment are not adjusted.
        doc.layers[1].remove_mask();
        assert!(doc.add_layer());
        doc.active_canvas_mut().clear(BLUE);
        assert_eq!(doc.flatten().get(2, 2), Some(BLUE));
        // Retune in place; non-adjustment layers refuse.
        doc.active = 1;
        assert!(doc.set_active_adjustment(Adjustment::Grayscale));
        assert_eq!(doc.active_layer().name, "Grayscale adjustment");
        doc.active = 0;
        assert!(!doc.set_active_adjustment(Adjustment::Sepia));
        // Stacked adjustments compose in order.
        let mut doc = Document::new(2, 2, RED);
        doc.add_adjustment_layer(Adjustment::Invert);
        doc.add_adjustment_layer(Adjustment::Invert);
        assert_eq!(doc.flatten().get(0, 0), Some(RED));
        // Reordering changes what is beneath: moving the top
        // invert below the background leaves one invert active.
        assert!(doc.move_active_down());
        assert!(doc.move_active_down());
        assert_eq!(doc.flatten().get(0, 0), Some(0xff00_ffff));
    }

    #[test]
    fn adjustment_layer_merge_and_refusals() {
        let mut doc = Document::new(4, 4, RED);
        doc.add_adjustment_layer(Adjustment::Invert);
        // Merge down bakes the effect into the layer below.
        assert!(doc.merge_down());
        assert_eq!(doc.layers.len(), 1);
        assert_eq!(doc.layers[0].canvas.get(1, 1), Some(0xff00_ffff));
        assert!(!doc.layers[0].is_adjustment());
        // Merging a pixel layer into an adjustment is refused
        // without mutating anything.
        doc.add_adjustment_layer(Adjustment::Sepia);
        doc.add_layer();
        doc.active_canvas_mut().clear(BLUE);
        let before = doc.clone();
        assert!(!doc.merge_down());
        assert_eq!(doc, before);
        // Mask-apply on an adjustment layer is refused (the
        // mask gates the effect and stays live).
        doc.active = 1;
        doc.layers[1].add_mask(128);
        assert!(!doc.apply_active_mask());
        assert!(doc.layers[1].has_mask());
        // Selection transform and text refuse adjustment layers.
        let sel = Selection::from_corners(0, 0, 2, 2);
        assert_eq!(
            doc.layers[1].transform_selection(sel, SelectionTransform::FlipHorizontal, WHITE),
            None
        );
        // Duplicate/delete work like any layer.
        assert!(doc.duplicate_active());
        assert!(doc.active_layer().is_adjustment());
        assert!(doc.delete_active());
        // Document transforms keep the adjustment + mask sized.
        doc.flip_horizontal();
        doc.rotate_90_cw();
        assert_eq!((doc.width, doc.height), (4, 4));
        assert!(doc.layers[1].is_adjustment());
        assert!(doc.layers[1].has_mask());
        doc.resize(6, 3, WHITE);
        assert_eq!(doc.layers[1].canvas.width, 6);
        assert!(doc.layers[1].has_mask());
    }

    #[test]
    fn neighbourhood_adjustment_layers_match_destructive_and_blend() {
        // Non-uniform base so neighbourhood kinds visibly act.
        let mut base = Canvas::new(8, 8, WHITE);
        for y in 0..8 {
            for x in 0..4 {
                base.set(x, y, BLACK);
            }
        }
        base.set(6, 6, RED);
        let cases: [(Adjustment, fn(&mut Canvas)); 9] = [
            (Adjustment::Blur, |c| c.blur()),
            (Adjustment::Sharpen, |c| c.sharpen()),
            (Adjustment::Emboss, |c| c.emboss()),
            (Adjustment::EdgeDetect, |c| c.edge_detect()),
            (Adjustment::Pixelate { block: 4 }, |c| c.pixelate(4)),
            (Adjustment::AutoLevels { clip_fraction: 0.0 }, |c| {
                let _ = c.auto_levels(0.0);
            }),
            (Adjustment::GaussianBlur { sigma: 1.5 }, |c| {
                c.gaussian_blur(1.5)
            }),
            (Adjustment::Median { radius: 1 }, |c| c.median_filter(1)),
            (
                Adjustment::Vignette {
                    strength: 0.6,
                    feather: 0.5,
                },
                |c| c.vignette(0.6, 0.5),
            ),
        ];
        for (adjustment, destructive) in cases {
            assert!(adjustment.is_neighbourhood(), "{adjustment:?}");
            // No fake per-pixel form.
            assert_eq!(adjustment.apply_pixel(RED), RED);
            let mut doc = Document::new(8, 8, WHITE);
            doc.layers[0].canvas = base.clone();
            assert!(doc.add_adjustment_layer(adjustment));
            let mut expected = base.clone();
            destructive(&mut expected);
            assert_eq!(doc.flatten().pixels, expected.pixels, "{adjustment:?}");
            // Pixels below untouched; merge-down bakes exactly.
            assert_eq!(doc.layers[0].canvas.pixels, base.pixels);
            assert!(doc.merge_down());
            assert_eq!(
                doc.layers[0].canvas.pixels, expected.pixels,
                "{adjustment:?}"
            );
        }
        // Auto-levels recomputes over what is beneath: editing
        // below re-stretches without touching the adjustment.
        let mut doc = Document::new(4, 1, 0xff40_4040);
        doc.layers[0].canvas.set(3, 0, 0xff80_8080);
        doc.add_adjustment_layer(Adjustment::AutoLevels { clip_fraction: 0.0 });
        assert_eq!(doc.flatten().get(0, 0), Some(BLACK));
        assert_eq!(doc.flatten().get(3, 0), Some(WHITE));
        doc.layers[0].canvas.set(3, 0, 0xff60_6060);
        assert_eq!(doc.flatten().get(3, 0), Some(WHITE));
        // Flat composite: honest no-op, not a crash/blackout.
        let mut flat = Document::new(3, 3, RED);
        flat.add_adjustment_layer(Adjustment::AutoLevels {
            clip_fraction: f32::NAN,
        });
        assert_eq!(flat.flatten().get(1, 1), Some(RED));
        // Sanitized parameters.
        assert_eq!(
            Adjustment::Pixelate { block: 0 }.sanitized(),
            Adjustment::Pixelate { block: 2 }
        );
        assert_eq!(
            Adjustment::Pixelate { block: u32::MAX }.sanitized(),
            Adjustment::Pixelate { block: 256 }
        );
        assert_eq!(
            Adjustment::AutoLevels { clip_fraction: 9.0 }.sanitized(),
            Adjustment::AutoLevels {
                clip_fraction: 0.25
            }
        );
        // Inconsistent canvas refused untouched (hostile input).
        let mut bad = Canvas::new(4, 4, RED);
        bad.pixels.truncate(3);
        Adjustment::Blur.apply_to_canvas(&mut bad);
        assert_eq!(bad.pixels, vec![RED; 3]);
    }

    #[test]
    fn adjustment_layer_blend_mode_is_honoured() {
        // Invert over mid-grey, Multiply blend: adjusted pixel
        // is 0x7f, backdrop 0x80 -> multiply = 0x80*0x7f/255.
        let mut doc = Document::new(2, 2, 0xff80_8080);
        doc.add_adjustment_layer(Adjustment::Invert);
        assert_eq!(doc.flatten().get(0, 0), Some(0xff7f_7f7f));
        doc.layers[1].blend = BlendMode::Multiply;
        let expected = blend_layer_pixel(0xff80_8080, 0xff7f_7f7f, 1.0, BlendMode::Multiply);
        assert_eq!(doc.flatten().get(0, 0), Some(expected));
        assert_ne!(expected, 0xff7f_7f7f);
        // Half opacity gates the blend; merge-down bakes the
        // same blended result flatten showed.
        doc.layers[1].opacity = 0.5;
        let shown = doc.flatten().pixels.clone();
        assert!(doc.merge_down());
        assert_eq!(doc.layers[0].canvas.pixels, shown);
    }

    #[test]
    fn drag_east_changes_width_only() {
        let sel = Selection {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        };
        // Even a wild vertical pointer position is ignored.
        assert_eq!(
            SelectionHandle::East.drag_target(sel, 49, 199, 200, 200, false),
            Selection {
                x: 10,
                y: 20,
                width: 40,
                height: 40
            }
        );
        assert_eq!(
            SelectionHandle::North.drag_target(sel, 199, 5, 200, 200, false),
            Selection {
                x: 10,
                y: 5,
                width: 30,
                height: 55
            }
        );
    }

    #[test]
    fn drag_past_anchor_clamps_to_1px_without_flipping() {
        let sel = Selection {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        };
        assert_eq!(
            SelectionHandle::SouthEast.drag_target(sel, 0, 0, 200, 200, false),
            Selection {
                x: 10,
                y: 20,
                width: 1,
                height: 1
            }
        );
        assert_eq!(
            SelectionHandle::NorthWest.drag_target(sel, 199, 199, 200, 200, false),
            Selection {
                x: 39,
                y: 59,
                width: 1,
                height: 1
            }
        );
    }

    #[test]
    fn drag_target_clamps_inside_canvas() {
        let sel = Selection {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        };
        let target = SelectionHandle::SouthEast.drag_target(sel, 500, 500, 100, 100, false);
        assert_eq!(
            target,
            Selection {
                x: 10,
                y: 20,
                width: 90,
                height: 80
            }
        );
        // Aspect-kept drags clamp inside too, anchor intact.
        let target = SelectionHandle::SouthEast.drag_target(sel, 500, 500, 100, 100, true);
        assert_eq!((target.x, target.y), (10, 20));
        assert!(target.x + target.width as i32 <= 100);
        assert!(target.y + target.height as i32 <= 100);
    }

    #[test]
    fn shift_corner_drag_keeps_aspect() {
        let sel = Selection {
            x: 10,
            y: 20,
            width: 30,
            height: 40,
        };
        // Dragging SE to double the width (height barely
        // moved) scales uniformly about the NW anchor.
        let target = SelectionHandle::SouthEast.drag_target(sel, 69, 65, 400, 400, true);
        assert_eq!(
            target,
            Selection {
                x: 10,
                y: 20,
                width: 60,
                height: 80
            }
        );
        let ratio = target.width as f32 / target.height as f32;
        assert!((ratio - 0.75).abs() < 0.02, "ratio {ratio}");
        // Shrinking by the dominant (vertical) axis.
        let target = SelectionHandle::SouthEast.drag_target(sel, 35, 39, 400, 400, true);
        assert_eq!((target.width, target.height), (15, 20));
        // Edge handles ignore keep-aspect.
        let target = SelectionHandle::East.drag_target(sel, 69, 59, 400, 400, true);
        assert_eq!((target.width, target.height), (60, 40));
    }

    #[test]
    fn scale_to_moves_mask_and_fully_inside_text() {
        // Non-uniform: 4x4 selection at (4,4) scaled into
        // 8x2 at (2,6): fx = 2, fy = 0.5, em size follows fy.
        let mut layer = Layer::new("L", Canvas::new(16, 16, WHITE));
        // 2x2 red block so the dest corner stays pure red
        // through the vertical half-scale blend.
        for (x, y) in [(4, 4), (5, 4), (4, 5), (5, 5)] {
            layer.canvas.set(x, y, RED);
        }
        layer.add_mask(255);
        layer.mask.as_mut().unwrap()[4 * 16 + 4] = 0; // hidden at (4,4)
        layer.mask.as_mut().unwrap()[5 * 16 + 4] = 0; // and (4,5), same blend reason
        layer.text_objects.push(text_obj(4.0, 4.0, 4.0, 2.0));
        let sel = Selection {
            x: 4,
            y: 4,
            width: 4,
            height: 4,
        };
        let dest = Selection {
            x: 2,
            y: 6,
            width: 8,
            height: 2,
        };
        assert_eq!(
            layer.transform_selection(sel, SelectionTransform::ScaleTo(dest), WHITE),
            Some(dest)
        );
        assert_eq!(layer.canvas.get(2, 6), Some(RED));
        assert_eq!(layer.canvas.get(4, 4), Some(WHITE), "origin cleared");
        // Mask hole travelled to the dest corner; the cleared
        // origin reveals again.
        assert_eq!(layer.mask_at(2, 6), 0);
        assert_eq!(layer.mask_at(4, 4), 255);
        let obj = &layer.text_objects[0];
        assert_eq!(
            (obj.x, obj.y, obj.width, obj.height, obj.size),
            (2.0, 6.0, 8.0, 1.0, 10.0)
        );
        assert_eq!((obj.raster.width, obj.raster.height), (8, 1));
        assert_eq!((obj.raster_origin_x, obj.raster_origin_y), (2, 6));
    }

    #[test]
    fn scale_to_leaves_partly_inside_text_untouched() {
        let mut layer = Layer::new("L", Canvas::new(16, 16, WHITE));
        // Straddles the selection's right edge.
        layer.text_objects.push(text_obj(6.0, 4.0, 4.0, 2.0));
        let sel = Selection {
            x: 4,
            y: 4,
            width: 4,
            height: 4,
        };
        let dest = Selection {
            x: 2,
            y: 6,
            width: 8,
            height: 2,
        };
        assert_eq!(
            layer.transform_selection(sel, SelectionTransform::ScaleTo(dest), WHITE),
            Some(dest)
        );
        let obj = &layer.text_objects[0];
        assert_eq!(
            (obj.x, obj.y, obj.width, obj.height, obj.size),
            (6.0, 4.0, 4.0, 2.0, 20.0)
        );
        assert_eq!((obj.raster.width, obj.raster.height), (4, 2));
        // A destination leaving the canvas is refused
        // atomically.
        let before = layer.clone();
        assert_eq!(
            layer.transform_selection(
                dest,
                SelectionTransform::ScaleTo(Selection {
                    x: 12,
                    y: 6,
                    width: 8,
                    height: 2
                }),
                WHITE
            ),
            None
        );
        assert_eq!(layer, before);
    }

    #[test]
    fn hostile_opacity_and_mask_stamp_never_poison_or_hang() {
        // Out-of-range opacity refuses (0 sentinel at pixel
        // level; empty flatten, proof21).
        for opacity in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -1.0, 2.0] {
            assert_eq!(blend_layer_pixel(WHITE, RED, opacity, BlendMode::Normal), 0);
            assert_eq!(
                blend_layer_pixel(WHITE, RED, opacity, BlendMode::Multiply),
                0
            );
        }
        let mut doc = Document::new(4, 4, WHITE);
        doc.add_layer();
        doc.active_canvas_mut().clear(RED);
        doc.layers[1].opacity = f32::NAN;
        assert_eq!((doc.flatten().width, doc.flatten().height), (0, 0));
        // NaN stamp: no mutation, no mask created.
        let layer = doc.active_layer_mut();
        assert_eq!(layer.paint_mask_stamp(f32::NAN, 1.0, 2.0, 0, 1.0), 0);
        assert_eq!(layer.paint_mask_stamp(1.0, 1.0, f32::INFINITY, 0, 1.0), 0);
        assert_eq!(layer.paint_mask_stamp(1.0, 1.0, 2.0, 0, f32::NAN), 0);
        assert_eq!(layer.paint_mask_stamp(1.0, 1.0, 2.0, 0, 0.0), 0);
        assert!(!layer.has_mask());
        // Enormous finite radius is clipped to the canvas and
        // still covers it; a far-away stamp touches nothing.
        assert_eq!(layer.paint_mask_stamp(2.0, 2.0, 1e30, 0, 1.0), 16);
        assert_eq!(layer.mask_at(0, 0), 0);
        assert_eq!(layer.paint_mask_stamp(1e30, 1e30, 2.0, 255, 1.0), 0);
    }

    #[test]
    fn extreme_selection_geometry_does_not_overflow() {
        let s = Selection::from_corners(i32::MIN, i32::MIN, i32::MAX, i32::MAX);
        assert_eq!((s.width, s.height), (u32::MAX, u32::MAX));
        // Width saturates one pixel short of the full i32
        // span (2^32 does not fit u32), honestly.
        assert!(s.contains(i32::MAX - 1, i32::MAX - 1));
        assert!(!s.contains(i32::MAX, i32::MAX));
        let clipped = s.clipped(10, 10).unwrap();
        assert_eq!(
            (clipped.x, clipped.y, clipped.width, clipped.height),
            (0, 0, 10, 10)
        );
        let edge = Selection {
            x: i32::MAX - 2,
            y: 0,
            width: u32::MAX,
            height: 4,
        };
        assert_eq!(SelectionHandle::SouthEast.position(edge), (i32::MAX, 3));
        assert_eq!(SelectionHandle::hit_test(edge, i32::MIN, 0, i32::MAX), None);
        let target =
            SelectionHandle::SouthEast.drag_target(edge, i32::MAX, i32::MAX, 100, 100, true);
        assert!(target.x >= 0 && target.x + target.width as i32 <= 100);
        assert!(target.y >= 0 && target.y + target.height as i32 <= 100);
        assert!(target.width >= 1 && target.height >= 1);
    }

    #[test]
    fn text_object_caps_ids_and_validation() {
        let mut doc = Document::new(8, 8, WHITE);
        // Stale next id colliding with a live object is skipped.
        let first = doc.add_text_object(text_obj(0.0, 0.0, 2.0, 1.0)).unwrap();
        doc.next_text_id = first;
        let second = doc.add_text_object(text_obj(0.0, 2.0, 2.0, 1.0)).unwrap();
        assert_ne!(first, second);
        // Invalid geometry / oversized text / mismatched raster refuse.
        let mut bad = text_obj(0.0, 0.0, 2.0, 1.0);
        bad.x = f32::NAN;
        assert_eq!(doc.add_text_object(bad), None);
        let mut bad = text_obj(0.0, 0.0, 2.0, 1.0);
        bad.text = "x".repeat(513);
        assert_eq!(doc.add_text_object(bad), None);
        let mut bad = text_obj(0.0, 0.0, 2.0, 1.0);
        bad.raster.pixels.pop();
        assert_eq!(doc.add_text_object(bad), None);
        assert_eq!(doc.text_object_count(), 2);
        // Id exhaustion refuses without wrapping or mutating.
        doc.next_text_id = u64::MAX;
        assert_eq!(doc.add_text_object(text_obj(0.0, 4.0, 2.0, 1.0)), None);
        assert_eq!(doc.text_object_count(), 2);
        assert!(!doc.duplicate_active());
        assert_eq!(doc.layers.len(), 1);
        // Per-layer cap.
        let mut doc = Document::new(8, 8, WHITE);
        for _ in 0..MAX_TEXT_OBJECTS_PER_LAYER {
            assert!(doc.add_text_object(text_obj(0.0, 0.0, 2.0, 1.0)).is_some());
        }
        assert_eq!(doc.add_text_object(text_obj(0.0, 0.0, 2.0, 1.0)), None);
        // Duplicate name stays within the project cap and ids
        // stay unique.
        let mut doc = Document::new(4, 4, WHITE);
        doc.layers[0].name = "n".repeat(300);
        doc.add_text_object(text_obj(0.0, 0.0, 2.0, 1.0)).unwrap();
        assert!(doc.duplicate_active());
        assert!(doc.layers[1].name.len() <= MAX_LAYER_NAME_BYTES);
        assert!(doc.layers[1].name.ends_with(" copy"));
        assert_ne!(
            doc.layers[0].text_objects[0].id,
            doc.layers[1].text_objects[0].id
        );
    }

    #[test]
    fn stale_active_empty_doc_and_merge_mismatch_are_safe() {
        let mut doc = Document::new(4, 4, WHITE);
        doc.add_layer();
        doc.active = usize::MAX;
        assert!(doc.move_active_down());
        assert_eq!(doc.active, 0);
        doc.active = usize::MAX;
        assert!(doc.delete_active());
        assert_eq!(doc.layers.len(), 1);
        // Empty document recovers through add_layer.
        let mut empty = Document {
            width: 2,
            height: 2,
            layers: Vec::new(),
            active: usize::MAX,
            next_text_id: 1,
        };
        assert!(!empty.delete_active());
        assert!(!empty.merge_down());
        assert!(empty.add_layer());
        assert_eq!((empty.layers.len(), empty.active), (1, 0));
        // Mismatched layer sizes refuse merge atomically.
        let mut doc = Document::new(4, 4, WHITE);
        doc.add_layer();
        doc.layers[1].canvas = Canvas::new(2, 2, RED);
        let before = doc.clone();
        assert!(!doc.merge_down());
        assert_eq!(doc, before);
        // Adjustment layer smaller than the composite: its
        // mask index past the end counts as unmasked, no panic.
        let mut doc = Document::new(4, 4, RED);
        doc.add_adjustment_layer(Adjustment::Invert);
        doc.layers[1].canvas = Canvas::new(1, 1, 0);
        doc.layers[1].add_mask(255);
        assert_eq!(doc.flatten().get(3, 3), Some(0xff00_ffff));
    }

    #[test]
    fn resize_refuses_out_of_limits_and_keeps_mask() {
        let mut doc = Document::new(4, 4, WHITE);
        doc.layers[0].add_mask(255);
        doc.layers[0].mask.as_mut().unwrap()[0] = 0;
        // Out-of-range sizes refuse unmutated (proof22),
        // never clamp to a different document size.
        doc.resize(0, u32::MAX, WHITE);
        assert_eq!((doc.width, doc.height), (4, 4));
        assert_eq!(
            (doc.layers[0].canvas.width, doc.layers[0].canvas.height),
            (4, 4)
        );
        assert!(doc.layers[0].has_mask());
        assert_eq!(doc.layers[0].mask_at(0, 0), 0);
        doc.resize(2, 6, WHITE);
        assert_eq!((doc.width, doc.height), (2, 6));
        assert!(doc.layers[0].has_mask());
        assert_eq!(doc.layers[0].mask_at(0, 0), 0);
        assert_eq!(doc.layers[0].mask_at(0, 5), 255);
    }

    #[test]
    fn history_entry_and_combined_byte_caps_bound_redo_too() {
        // Entry cap: tiny snapshots cannot accumulate forever.
        let mut doc = Document::new(1, 1, WHITE);
        let mut h = DocHistory::new(usize::MAX);
        for _ in 0..MAX_HISTORY_ENTRIES + 50 {
            h.push(&doc);
        }
        assert_eq!(h.undo_depth(), MAX_HISTORY_ENTRIES);
        // Combined byte cap across undo+redo: undoing moves
        // snapshots to redo without growing total retention
        // past the cap (one snapshot always kept).
        let mut doc = Document::new(16, 16, WHITE);
        let snap = doc.byte_size();
        let mut h = DocHistory::new(snap * 3);
        for i in 0..10 {
            doc.active_canvas_mut().clear(0xff00_0000 | i);
            h.push(&doc);
        }
        assert!(h.undo_depth() <= 3, "undo {}", h.undo_depth());
        while h.undo(&mut doc) {}
        assert!(h.redo_depth() <= 3, "redo {}", h.redo_depth());
        assert!(h.can_redo());
        while h.redo(&mut doc) {}
        assert!(h.undo_depth() <= 3, "undo {}", h.undo_depth());
        // Zero cap still keeps exactly one undo step.
        let mut h = DocHistory::new(0);
        h.push(&doc);
        h.push(&doc);
        assert_eq!(h.undo_depth(), 1);
        assert!(h.undo(&mut doc));
        assert_eq!(h.redo_depth(), 1);
    }

    #[test]
    fn composite_over_clips_and_tolerates_mismatched_buffers() {
        let mut canvas = Canvas::new(4, 4, WHITE);
        let mut obj = text_obj(0.0, 0.0, 2.0, 1.0);
        obj.raster_origin_x = i32::MAX;
        obj.raster_origin_y = i32::MIN;
        assert_eq!(obj.composite_over(&mut canvas), 0);
        obj.raster_origin_x = 3;
        obj.raster_origin_y = 3;
        assert_eq!(obj.composite_over(&mut canvas), 1);
        assert_eq!(canvas.get(3, 3), Some(RED));
        // Truncated raster buffer: missing pixels are skipped.
        obj.raster_origin_x = 0;
        obj.raster_origin_y = 0;
        obj.raster.pixels.truncate(1);
        assert_eq!(obj.composite_over(&mut canvas), 1);
        // Hostile hit-test geometry.
        obj.width = f32::INFINITY;
        assert!(!obj.contains(100.0, 0.0, f32::NAN) || obj.contains(0.5, 0.5, f32::NAN));
        assert!(!obj.contains(f32::NAN, 0.0, 3.0));
    }
    #[test]
    fn resize_canvas_anchors_layers_masks_and_text() {
        let mut doc = Document::new(4, 3, WHITE);
        doc.layers[0].canvas.set(0, 0, RED);
        assert!(doc.add_layer());
        doc.layers[1].canvas.set(3, 2, RED);
        doc.layers[1].add_mask(0);
        // Grow centred: offset (+2, +1).
        assert!(doc.resize_canvas(8, 5, 2, 1, WHITE));
        assert_eq!((doc.width, doc.height), (8, 5));
        assert_eq!(doc.layers[0].canvas.get(2, 1), Some(RED));
        assert_eq!(
            doc.layers[0].canvas.get(0, 0),
            Some(WHITE),
            "bottom grows bg"
        );
        assert_eq!(
            doc.layers[1].canvas.get(0, 0),
            Some(0),
            "upper grows transparent"
        );
        assert_eq!(doc.layers[1].canvas.get(5, 3), Some(RED));
        assert_eq!(doc.layers[1].mask_at(0, 0), 255, "new mask area reveals");
        assert_eq!(doc.layers[1].mask_at(2, 1), 0, "old mask shifted");
        // Shrink with negative offset crops top/left.
        assert!(doc.resize_canvas(4, 3, -2, -1, WHITE));
        assert_eq!(doc.layers[0].canvas.get(0, 0), Some(RED));
        // Refusals do not mutate.
        let before = doc.clone();
        assert!(!doc.resize_canvas(0, 3, 0, 0, WHITE));
        assert!(!doc.resize_canvas(8193, 3, 0, 0, WHITE));
        assert!(!doc.resize_canvas(4, 3, 0, 0, WHITE), "no-op");
        assert_eq!(doc, before);
    }

    #[test]
    fn rename_layer_sanitizes_and_refuses_empty() {
        let mut doc = Document::new(2, 2, WHITE);
        assert!(doc.rename_layer(0, "  Sky\u{202e}line\n "));
        assert_eq!(doc.layers[0].name, "Skyline");
        assert!(!doc.rename_layer(0, "Skyline"), "unchanged");
        assert!(!doc.rename_layer(0, " \u{202e}\t "));
        assert!(!doc.rename_layer(9, "Nope"));
        assert_eq!(doc.layers[0].name, "Skyline");
        let long = "x".repeat(400);
        assert!(doc.rename_layer(0, &long));
        assert_eq!(doc.layers[0].name.len(), 256);
    }
    #[test]
    fn blend_over_semi_transparent_backdrop_is_premultiplied() {
        // Half-transparent red backdrop, opaque blue source,
        // Multiply: W3C gives opaque blue at ~50%, not black.
        let out = blend_layer_pixel(0x80ff_0000, 0xff00_00ff, 1.0, BlendMode::Multiply);
        assert_eq!(out >> 24, 0xff);
        assert!((out & 0xff) >= 0x70 && (out & 0xff) <= 0x90, "{out:08x}");
        assert_eq!((out >> 16) & 0xff, 0);
        // Transparent backdrop RGB must not matter.
        for mode in BlendMode::ALL {
            assert_eq!(
                blend_layer_pixel(0x00ff_0000, 0x8000_00ff, 1.0, mode),
                blend_layer_pixel(0x0000_0000, 0x8000_00ff, 1.0, mode),
                "{mode:?}"
            );
        }
    }

    #[test]
    fn merge_down_refuses_non_equivalent_below_layer() {
        let mut doc = Document::new(4, 4, WHITE);
        assert!(doc.add_layer());
        doc.layers[1].canvas.set(0, 0, RED);
        let before = doc.flatten();
        assert!(doc.merge_down());
        assert_eq!(doc.flatten().pixels, before.pixels, "flatten-equivalent");
        // Hidden below: refuse, nothing changes.
        let mut doc = Document::new(4, 4, WHITE);
        assert!(doc.add_layer());
        doc.layers[0].visible = false;
        let before = doc.clone();
        assert!(doc.merge_down_refusal().is_some());
        assert!(!doc.merge_down());
        assert_eq!(doc, before);
        // Translucent / blended / masked below: refuse.
        for mutate in 0..3 {
            let mut doc = Document::new(4, 4, WHITE);
            assert!(doc.add_layer());
            match mutate {
                0 => doc.layers[0].opacity = 0.5,
                1 => doc.layers[0].blend = BlendMode::Multiply,
                _ => doc.layers[0].add_mask(255),
            }
            assert!(!doc.merge_down(), "case {mutate}");
            assert_eq!(doc.layers.len(), 2);
        }
    }

    // ---- proof/depth round: seeded + hostile-input tests ----

    fn proof_rng(state: &mut u64) -> u64 {
        let mut s = *state;
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *state = s;
        s
    }

    fn proof_adjustments() -> Vec<Adjustment> {
        vec![
            Adjustment::Invert,
            Adjustment::Grayscale,
            Adjustment::Sepia,
            Adjustment::BrightnessContrast {
                brightness: 0.2,
                contrast: 1.4,
            },
            Adjustment::Saturation { scale: 1.8 },
            Adjustment::HueShift { degrees: 75.0 },
            Adjustment::Levels {
                black: 0.1,
                white: 0.9,
            },
            Adjustment::Gamma { gamma: 1.8 },
            Adjustment::Posterize { levels: 4 },
            Adjustment::Threshold { level: 100 },
            Adjustment::Blur,
            Adjustment::Sharpen,
            Adjustment::Emboss,
            Adjustment::EdgeDetect,
            Adjustment::Pixelate { block: 3 },
            Adjustment::AutoLevels {
                clip_fraction: 0.05,
            },
            Adjustment::GaussianBlur { sigma: 1.6 },
            Adjustment::Median { radius: 2 },
            Adjustment::Vignette {
                strength: 0.7,
                feather: 0.6,
            },
        ]
    }

    #[test]
    fn proof_adjustment_blend_preserves_backdrop_alpha() {
        // An adjustment transforms the composite beneath; it
        // is not a new layer of paint, so a non-Normal blend
        // mode must not inflate semi-transparent coverage.
        for mode in BlendMode::ALL {
            for adjustment in proof_adjustments() {
                let mut doc = Document::new(3, 3, 0x8080_8080);
                doc.add_adjustment_layer(adjustment);
                doc.layers[1].blend = mode;
                let flat = doc.flatten();
                if !adjustment.is_neighbourhood() {
                    assert!(
                        flat.pixels.iter().all(|p| p >> 24 == 0x80),
                        "{adjustment:?} {mode:?} changed alpha: {:08x}",
                        flat.pixels[0]
                    );
                }
            }
        }
        // Exact colour: Invert over alpha-128 mid-grey with
        // Multiply blends 128 with 127 -> 64 (rounded), alpha
        // stays 128.
        let mut doc = Document::new(1, 1, 0x8080_8080);
        doc.add_adjustment_layer(Adjustment::Invert);
        doc.layers[1].blend = BlendMode::Multiply;
        assert_eq!(doc.flatten().pixels, vec![0x8040_4040]);
        // Half gate interpolates colour, not coverage.
        doc.layers[1].opacity = 0.5;
        let px = doc.flatten().pixels[0];
        assert_eq!(px >> 24, 0x80);
        assert!(((px & 0xff) as i32 - 96).abs() <= 1, "{px:08x}");
    }

    #[test]
    fn proof_adjustment_partial_gate_is_premultiplied() {
        // Blur spreads white alpha into the transparent
        // middle pixel; at half opacity that pixel is
        // half-strength white, not dark grey. A straight
        // (non-premultiplied) lerp darkens it to 128.
        let mut doc = Document::new(3, 1, WHITE);
        doc.layers[0].canvas.pixels = vec![WHITE, 0, 0];
        doc.add_adjustment_layer(Adjustment::Blur);
        doc.layers[1].opacity = 0.5;
        let mid = doc.flatten().pixels[1];
        assert!((42..=43).contains(&(mid >> 24)), "{mid:08x}");
        assert_eq!(mid & 0x00ff_ffff, 0x00ff_ffff, "{mid:08x}");
        // Inverting transparency stays canonical transparent
        // black at any gate/mode, never stored RGB.
        for mode in BlendMode::ALL {
            let mut doc = Document::new(2, 2, 0);
            doc.add_adjustment_layer(Adjustment::Invert);
            doc.layers[1].blend = mode;
            doc.layers[1].opacity = 0.5;
            assert!(
                doc.flatten().pixels.iter().all(|&p| p == 0),
                "{mode:?} tinted transparency"
            );
        }
    }

    #[test]
    fn proof_flatten_mismatched_layer_geometry_is_coordinate_true() {
        // Layer wider than the document: only the intersecting
        // columns show; row 2 must not inherit row 1's tail
        // through a flat zip.
        let mut doc = Document::new(2, 2, 0);
        doc.layers[0].canvas =
            Canvas::from_pixels(4, 1, vec![RED, 0xff00_ff00, BLUE, WHITE]).unwrap();
        let flat = doc.flatten();
        assert_eq!(flat.pixels, vec![RED, 0xff00_ff00, 0, 0]);
        // Layer narrower than the document, with a mask: the
        // mask gates by (x, y), and pixels land in their own
        // rows.
        let mut doc = Document::new(4, 2, WHITE);
        doc.add_layer();
        doc.layers[1].canvas = Canvas::new(2, 2, RED);
        doc.layers[1].mask = Some(vec![0, 255, 255, 255]);
        let flat = doc.flatten();
        assert_eq!(flat.get(0, 0), Some(WHITE), "masked out");
        assert_eq!(flat.get(1, 0), Some(RED));
        assert_eq!(flat.get(0, 1), Some(RED));
        assert_eq!(flat.get(1, 1), Some(RED));
        assert_eq!(flat.get(2, 0), Some(WHITE), "outside layer");
        assert_eq!(flat.get(3, 1), Some(WHITE), "outside layer");
        // Adjustment mask narrower than the document gates by
        // coordinates too; outside its bounds is unmasked.
        let mut doc = Document::new(2, 2, WHITE);
        doc.add_adjustment_layer(Adjustment::Invert);
        doc.layers[1].canvas = Canvas::new(1, 2, 0);
        doc.layers[1].mask = Some(vec![255, 0]);
        let flat = doc.flatten();
        assert_eq!(flat.get(0, 0), Some(BLACK));
        assert_eq!(flat.get(1, 0), Some(BLACK), "unmasked outside");
        assert_eq!(flat.get(0, 1), Some(WHITE), "masked out");
        assert_eq!(flat.get(1, 1), Some(BLACK), "unmasked outside");
    }

    #[test]
    fn proof_merge_down_refuses_truncated_buffers() {
        // Same declared size, short pixel buffer: merging must
        // refuse without deleting the top layer (a flat zip
        // used to merge a prefix and drop the rest silently).
        let mut doc = Document::new(2, 2, WHITE);
        doc.add_layer();
        doc.layers[1].canvas.pixels.truncate(1);
        let before = doc.clone();
        assert!(!doc.merge_down());
        assert_eq!(doc, before);
        // Truncated below layer.
        let mut doc = Document::new(2, 2, WHITE);
        doc.add_layer();
        doc.layers[0].canvas.pixels.truncate(2);
        let before = doc.clone();
        assert!(!doc.merge_down());
        assert_eq!(doc, before);
        // Adjustment bake into a truncated below layer must
        // not report success while changing nothing.
        let mut doc = Document::new(2, 2, WHITE);
        doc.add_adjustment_layer(Adjustment::Blur);
        doc.layers[0].canvas.pixels.truncate(1);
        let before = doc.clone();
        assert!(!doc.merge_down());
        assert_eq!(doc, before);
    }

    #[test]
    fn proof_empty_document_and_inconsistent_layer_do_not_panic() {
        let mut doc = Document {
            width: 2,
            height: 2,
            layers: Vec::new(),
            active: 5,
            next_text_id: 1,
        };
        assert!(!doc.set_active_adjustment(Adjustment::Invert));
        assert!(!doc.apply_active_mask());
        assert!(!doc.delete_active());
        assert!(!doc.duplicate_active());
        assert!(!doc.move_active_up());
        assert!(!doc.move_active_down());
        assert!(!doc.merge_down());
        assert_eq!(doc.flatten().pixels, vec![0; 4]);
        assert!(doc.add_layer());
        assert_eq!(doc.layers.len(), 1);
        // Mask painting on a layer whose buffer disagrees with
        // its declared size refuses instead of indexing a
        // short mask.
        let mut layer = Layer::new(
            "bad",
            Canvas {
                width: 4,
                height: 4,
                pixels: vec![RED; 3],
            },
        );
        assert_eq!(layer.paint_mask_stamp(2.0, 2.0, 2.0, 0, 1.0), 0);
        assert!(layer.mask.is_none());
    }

    #[test]
    fn proof_adjustment_seeded_gate_and_identity_invariants() {
        let mut state = 0x0bad_c0de_1234_5678u64;
        let base_pixels: Vec<u32> = (0..8 * 6).map(|_| proof_rng(&mut state) as u32).collect();
        for adjustment in proof_adjustments() {
            for mode in BlendMode::ALL {
                // Zero opacity and zero mask are exact no-ops
                // versus the document without the adjustment.
                for gate in 0..2 {
                    let mut doc = Document::new(8, 6, 0);
                    doc.layers[0].canvas.pixels = base_pixels.clone();
                    let plain = doc.flatten().pixels;
                    doc.add_adjustment_layer(adjustment);
                    doc.layers[1].blend = mode;
                    if gate == 0 {
                        doc.layers[1].opacity = 0.0;
                    } else {
                        doc.layers[1].add_mask(0);
                    }
                    assert_eq!(
                        doc.flatten().pixels,
                        plain,
                        "{adjustment:?} {mode:?} gate {gate} leaked"
                    );
                }
            }
        }
        // Identity adjustments at full Normal gate reproduce
        // the base exactly, semi-transparent pixels included.
        for adjustment in [
            Adjustment::Saturation { scale: 1.0 },
            Adjustment::Gamma { gamma: 1.0 },
            Adjustment::Levels {
                black: 0.0,
                white: 1.0,
            },
            Adjustment::BrightnessContrast {
                brightness: 0.0,
                contrast: 1.0,
            },
            Adjustment::Posterize { levels: 255 },
            Adjustment::Vignette {
                strength: 0.0,
                feather: 0.9,
            },
        ] {
            let mut doc = Document::new(8, 6, 0);
            doc.layers[0].canvas.pixels = base_pixels.clone();
            let plain = doc.flatten().pixels;
            doc.add_adjustment_layer(adjustment);
            assert_eq!(doc.flatten().pixels, plain, "{adjustment:?} not identity");
        }
        // Hue shift by whole turns is identity within the
        // HSV round-trip's one-step quantization.
        for degrees in [0.0, 360.0, 720.0, -360.0] {
            let mut doc = Document::new(8, 6, 0);
            doc.layers[0].canvas.pixels = base_pixels.clone();
            let plain = doc.flatten().pixels;
            doc.add_adjustment_layer(Adjustment::HueShift { degrees });
            for (want, got) in plain.iter().zip(&doc.flatten().pixels) {
                assert_eq!(want >> 24, got >> 24);
                for shift in [16u32, 8, 0] {
                    let d = ((want >> shift) & 0xff) as i32 - ((got >> shift) & 0xff) as i32;
                    assert!(d.abs() <= 1, "hue {degrees} shifted by {d}");
                }
            }
        }
        // Hostile parameters sanitize to a stable form.
        for adjustment in [
            Adjustment::BrightnessContrast {
                brightness: f32::NAN,
                contrast: f32::INFINITY,
            },
            Adjustment::Saturation { scale: f32::NAN },
            Adjustment::HueShift {
                degrees: f32::INFINITY,
            },
            Adjustment::Levels {
                black: 9.0,
                white: -9.0,
            },
            Adjustment::Gamma { gamma: 0.0 },
            Adjustment::Posterize { levels: 0 },
            Adjustment::Threshold { level: u32::MAX },
            Adjustment::Pixelate { block: 0 },
            Adjustment::AutoLevels {
                clip_fraction: f32::NAN,
            },
            Adjustment::GaussianBlur { sigma: f32::NAN },
            Adjustment::Median { radius: u32::MAX },
            Adjustment::Vignette {
                strength: f32::INFINITY,
                feather: f32::NAN,
            },
        ] {
            let once = adjustment.sanitized();
            assert_eq!(once.sanitized(), once, "{adjustment:?} unstable");
            let mut doc = Document::new(4, 3, 0x8080_8080);
            doc.add_adjustment_layer(adjustment);
            let _ = doc.flatten();
        }
    }

    #[test]
    fn proof_blend_channel_identities() {
        // Neutral-element identities of each blend mode over
        // an opaque backdrop, for every backdrop value.
        for d in 0..=255u32 {
            let dst = 0xff00_0000 | (d << 16) | (d << 8) | d;
            let chan = |px: u32| px & 0xff;
            assert_eq!(
                chan(blend_layer_pixel(dst, WHITE, 1.0, BlendMode::Multiply)),
                d
            );
            assert_eq!(
                chan(blend_layer_pixel(dst, BLACK, 1.0, BlendMode::Screen)),
                d
            );
            assert_eq!(
                chan(blend_layer_pixel(dst, BLACK, 1.0, BlendMode::ColorDodge)),
                d
            );
            assert_eq!(
                chan(blend_layer_pixel(dst, WHITE, 1.0, BlendMode::ColorBurn)),
                d
            );
            assert_eq!(
                chan(blend_layer_pixel(dst, dst, 1.0, BlendMode::Difference)),
                0
            );
            assert_eq!(chan(blend_layer_pixel(dst, dst, 1.0, BlendMode::Darken)), d);
            assert_eq!(
                chan(blend_layer_pixel(dst, dst, 1.0, BlendMode::Lighten)),
                d
            );
            // Mid-grey is the neutral element of Overlay and
            // Hard Light (within the 127.5 rounding step).
            for mode in [BlendMode::Overlay, BlendMode::HardLight] {
                let out = chan(blend_layer_pixel(dst, 0xff80_8080, 1.0, mode)) as i32;
                assert!((out - d as i32).abs() <= 1, "{mode:?} d={d} -> {out}");
            }
            // Zero opacity keeps dst; hostile opacity
            // refuses (proof21).
            assert_eq!(blend_layer_pixel(dst, RED, 0.0, BlendMode::Multiply), dst);
            for opacity in [f32::NAN, f32::INFINITY, -1.0] {
                assert_eq!(blend_layer_pixel(dst, RED, opacity, BlendMode::Multiply), 0);
            }
        }
        // Overlay/HardLight neutral grey is exact at the
        // midpoint backdrop, not one step bright.
        assert_eq!(
            blend_layer_pixel(0xff80_8080, 0xff80_8080, 1.0, BlendMode::Overlay),
            0xff80_8080
        );
        assert_eq!(
            blend_layer_pixel(0xff80_8080, 0xff80_8080, 1.0, BlendMode::HardLight),
            0xff80_8080
        );
    }

    #[test]
    fn proof_merge_down_flatten_equivalence_seeded() {
        let mut state = 0x1357_9bdf_2468_ace0u64;
        for round in 0..40 {
            let (w, h) = (6, 5);
            let mut doc = Document::new(w, h, 0);
            for p in &mut doc.layers[0].canvas.pixels {
                *p = (proof_rng(&mut state) as u32) | 0xff00_0000;
            }
            if round % 2 == 0 {
                doc.add_layer();
                for p in &mut doc.layers[1].canvas.pixels {
                    *p = proof_rng(&mut state) as u32;
                }
            } else {
                let adjustments = proof_adjustments();
                let adjustment = adjustments[(proof_rng(&mut state) as usize) % adjustments.len()];
                doc.add_adjustment_layer(adjustment);
            }
            doc.layers[1].blend = BlendMode::ALL[(proof_rng(&mut state) % 12) as usize];
            doc.layers[1].opacity = (proof_rng(&mut state) % 101) as f32 / 100.0;
            if round % 3 == 0 {
                doc.layers[1].mask =
                    Some((0..w * h).map(|_| proof_rng(&mut state) as u8).collect());
            }
            let before = doc.flatten().pixels;
            assert!(doc.merge_down(), "round {round}");
            assert_eq!(doc.layers.len(), 1);
            assert_eq!(doc.flatten().pixels, before, "round {round} changed image");
        }
    }

    #[test]
    fn proof_document_transforms_and_layer_ops_seeded() {
        let mut state = 0x2468_ace0_1357_9bdfu64;
        let mut doc = Document::new(7, 5, 0);
        for p in &mut doc.layers[0].canvas.pixels {
            *p = (proof_rng(&mut state) as u32) | 0xff00_0000;
        }
        doc.add_layer();
        for p in &mut doc.layers[1].canvas.pixels {
            *p = proof_rng(&mut state) as u32;
        }
        doc.layers[1].mask = Some((0..35).map(|_| proof_rng(&mut state) as u8).collect());
        doc.add_adjustment_layer(Adjustment::GaussianBlur { sigma: 1.2 });
        let original = doc.flatten().pixels;
        doc.flip_horizontal();
        doc.flip_horizontal();
        assert_eq!(doc.flatten().pixels, original);
        doc.flip_vertical();
        doc.flip_vertical();
        assert_eq!(doc.flatten().pixels, original);
        for _ in 0..4 {
            doc.rotate_90_cw();
        }
        assert_eq!((doc.width, doc.height), (7, 5));
        assert_eq!(doc.flatten().pixels, original);
        // Random layer ops keep the model invariants.
        for _ in 0..300 {
            match proof_rng(&mut state) % 6 {
                0 => {
                    doc.add_layer();
                }
                1 => {
                    doc.add_adjustment_layer(Adjustment::Invert);
                }
                2 => {
                    doc.duplicate_active();
                }
                3 => {
                    doc.delete_active();
                }
                4 => {
                    doc.move_active_up();
                }
                _ => {
                    doc.move_active_down();
                }
            }
            assert!(!doc.layers.is_empty() && doc.layers.len() <= MAX_LAYERS);
            assert!(doc.active < doc.layers.len());
            let flat = doc.flatten();
            assert_eq!((flat.width, flat.height), (doc.width, doc.height));
            assert_eq!(flat.pixels.len(), (doc.width * doc.height) as usize);
        }
    }

    #[test]
    fn proof_selection_handle_drag_seeded_stays_inside() {
        let mut state = 0x1111_2222_3333_4444u64;
        for _ in 0..2000 {
            let canvas_w = (proof_rng(&mut state) % 64 + 1) as u32;
            let canvas_h = (proof_rng(&mut state) % 64 + 1) as u32;
            let sel = Selection {
                x: (proof_rng(&mut state) % 80) as i32 - 10,
                y: (proof_rng(&mut state) % 80) as i32 - 10,
                width: (proof_rng(&mut state) % 80) as u32,
                height: (proof_rng(&mut state) % 80) as u32,
            };
            let handle = SelectionHandle::ALL[(proof_rng(&mut state) % 8) as usize];
            let px = (proof_rng(&mut state) % 200) as i32 - 50;
            let py = (proof_rng(&mut state) % 200) as i32 - 50;
            for keep_aspect in [false, true] {
                let out = handle.drag_target(sel, px, py, canvas_w, canvas_h, keep_aspect);
                assert!(out.x >= 0 && out.y >= 0, "{out:?}");
                assert!(out.width >= 1 && out.height >= 1, "{out:?}");
                assert!(
                    out.x as u32 + out.width <= canvas_w,
                    "{out:?} vs {canvas_w}"
                );
                assert!(
                    out.y as u32 + out.height <= canvas_h,
                    "{out:?} vs {canvas_h}"
                );
            }
            // Extreme selections never overflow position/hit.
            let extreme = Selection {
                x: i32::MAX - 1,
                y: i32::MIN + 1,
                width: u32::MAX,
                height: u32::MAX,
            };
            let (hx, hy) = handle.position(extreme);
            assert!(SelectionHandle::hit_test(extreme, hx, hy, 0).is_some());
            assert!(!extreme.contains(i32::MIN, i32::MAX));
            assert!(Selection::from_corners(i32::MIN, i32::MIN, i32::MAX, i32::MAX).contains(0, 0));
        }
    }

    #[test]
    fn proof_adjustment_at_bottom_and_hostile_text_move() {
        // Adjustment with nothing beneath it: every kind and
        // mode flattens to canonical transparency.
        for adjustment in proof_adjustments() {
            for mode in BlendMode::ALL {
                let mut doc = Document::new(4, 3, 0);
                doc.layers[0] = Layer::adjustment_layer(4, 3, adjustment);
                doc.layers[0].blend = mode;
                assert!(
                    doc.flatten().pixels.iter().all(|&p| p == 0),
                    "{adjustment:?} {mode:?} over nothing"
                );
            }
        }
        // Identity adjustment under a non-Normal blend is not
        // identity: the blend still applies to the backdrop.
        let mut doc = Document::new(1, 1, 0xff80_8080);
        doc.add_adjustment_layer(Adjustment::Saturation { scale: 1.0 });
        doc.layers[1].blend = BlendMode::Multiply;
        assert_eq!(doc.flatten().pixels, vec![0xff40_4040]);
        // Moving a text object whose stored geometry is
        // hostile refuses instead of writing NaN-derived
        // raster origins.
        let mut doc = Document::new(8, 8, WHITE);
        let id = doc.add_text_object(text_obj(1.0, 1.0, 4.0, 4.0)).unwrap();
        doc.layers[0].text_objects[0].x = f32::NAN;
        assert!(!doc.move_text_object(0, id, 2.0, 2.0));
        assert!(!doc.move_text_object(0, id, f32::INFINITY, 2.0));
    }
}
